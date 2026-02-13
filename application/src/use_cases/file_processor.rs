use async_trait::async_trait;
use std::future::Future;
use std::path::PathBuf;

use crate::errors::ScanError;
use crate::ports::outbound::file_processor::FileProcessor;

#[derive(Debug, Default, Clone, Copy)]
pub struct InlineFileProcessor;

impl InlineFileProcessor {
    pub fn new() -> Self {
        Self
    }
}

#[async_trait]
impl FileProcessor for InlineFileProcessor {
    async fn process_files<T, F, Fut>(&self, files: Vec<PathBuf>, f: F) -> Result<Vec<T>, ScanError>
    where
        T: Send,
        F: Fn(PathBuf) -> Fut + Send + Sync,
        Fut: Future<Output = Result<T, ScanError>> + Send,
    {
        let mut out = Vec::with_capacity(files.len());
        for file in files {
            out.push(f(file).await?);
        }
        Ok(out)
    }
}
