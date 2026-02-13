use async_trait::async_trait;
use std::path::{Path, PathBuf};

use crate::errors::RepoError;

#[async_trait]
pub trait CodebaseRepository: Send + Sync {
    async fn list_js_files(&self, root: &Path) -> Result<Vec<PathBuf>, RepoError>;
    async fn read_file(&self, path: &Path) -> Result<String, RepoError>;
    async fn read_file_lines(
        &self,
        path: &Path,
        start: u32,
        end: u32,
    ) -> Result<Vec<String>, RepoError>;
}
