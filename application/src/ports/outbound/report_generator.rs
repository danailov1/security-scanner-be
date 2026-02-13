use async_trait::async_trait;

use crate::errors::ReportError;
use crate::reports::ScanReport;

#[async_trait]
pub trait ReportGenerator: Send + Sync {
    async fn generate_html(&self, report: &ScanReport) -> Result<String, ReportError>;
    async fn generate_json(&self, report: &ScanReport) -> Result<String, ReportError>;
}
