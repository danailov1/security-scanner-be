use async_trait::async_trait;
use std::path::Path;

use domain::value_objects::ScanId;

use crate::errors::ScanError;

#[async_trait]
pub trait ScanProjectUseCase: Send + Sync {
    async fn scan_project(
        &self,
        project_path: &Path,
        project_name: Option<String>,
        target_url: Option<String>,
    ) -> Result<ScanId, ScanError>;
}
