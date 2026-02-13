use async_trait::async_trait;
use std::future::Future;
use std::path::PathBuf;

use crate::errors::ScanError;

#[async_trait]
pub trait FileProcessor: Send + Sync {
    async fn process_files<T, F, Fut>(&self, files: Vec<PathBuf>, f: F) -> Result<Vec<T>, ScanError>
    where
        T: Send,
        F: Fn(PathBuf) -> Fut + Send + Sync,
        Fut: Future<Output = Result<T, ScanError>> + Send;
}
