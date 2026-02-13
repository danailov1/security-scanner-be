use async_trait::async_trait;
use futures::stream::{FuturesUnordered, StreamExt};
use std::future::Future;
use std::path::PathBuf;
use std::sync::Arc;
use tokio::sync::Semaphore;

use application::errors::ScanError;
use application::ports::outbound::file_processor::FileProcessor;

#[derive(Debug, Clone)]
pub struct TokioFileProcessor {
    max_concurrency: usize,
}

impl TokioFileProcessor {
    pub fn new(max_concurrency: usize) -> Self {
        Self {
            max_concurrency: max_concurrency.max(1),
        }
    }
}

#[async_trait]
impl FileProcessor for TokioFileProcessor {
    async fn process_files<T, F, Fut>(&self, files: Vec<PathBuf>, f: F) -> Result<Vec<T>, ScanError>
    where
        T: Send,
        F: Fn(PathBuf) -> Fut + Send + Sync,
        Fut: Future<Output = Result<T, ScanError>> + Send,
    {
        let sem = Arc::new(Semaphore::new(self.max_concurrency));
        let mut futures = FuturesUnordered::new();

        let f_ref = &f;
        for file in files {
            let sem = sem.clone();
            let fut = f_ref(file);
            futures.push(async move {
                let _permit = sem
                    .acquire_owned()
                    .await
                    .map_err(|_| ScanError::Dynamic("semaphore closed".into()))?;
                fut.await
            });
        }

        let mut out = Vec::new();
        while let Some(res) = futures.next().await {
            out.push(res?);
        }

        Ok(out)
    }
}
