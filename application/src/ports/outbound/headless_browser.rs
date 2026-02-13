use async_trait::async_trait;

use crate::errors::BrowserError;

#[derive(Debug, Clone)]
pub struct DomScanInput {
    pub url: String,
    pub payloads: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct DomScanResult {
    pub payload: String,
    pub success: bool,
    pub evidence: String,
}

#[async_trait]
pub trait HeadlessBrowser: Send + Sync {
    async fn run_dom_scan(
        &self,
        input: DomScanInput,
        timeout_ms: i64,
    ) -> Result<Vec<DomScanResult>, BrowserError>;
}
