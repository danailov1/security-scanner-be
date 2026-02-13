use async_trait::async_trait;

use domain::value_objects::ScanId;

use crate::errors::ScanError;
use crate::reports::ReportOutput;

#[async_trait]
pub trait ReportUseCase: Send + Sync {
    async fn generate_report(&self, scan_id: ScanId) -> Result<ReportOutput, ScanError>;
}
