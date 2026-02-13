use async_trait::async_trait;

use domain::value_objects::{ProjectId, ScanId};

use crate::errors::ScanError;

pub mod dynamic_scan;
pub mod dom_dynamic;

pub use dynamic_scan::*;
pub use dom_dynamic::*;

#[async_trait]
pub trait DynamicScanUseCase: Send + Sync {
    async fn run_dynamic(
        &self,
        scan_id: ScanId,
        project_id: ProjectId,
        target_url: &str,
    ) -> Result<(), ScanError>;
}

pub struct NoDynamic;

#[async_trait]
impl DynamicScanUseCase for NoDynamic {
    async fn run_dynamic(
        &self,
        _scan_id: ScanId,
        _project_id: ProjectId,
        _target_url: &str,
    ) -> Result<(), ScanError> {
        Err(ScanError::Dynamic("dynamic scanning not configured".into()))
    }
}
