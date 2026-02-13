use domain::entities::Vulnerability;
use domain::value_objects::{ProjectId, ScanId, Timestamp};

#[derive(Debug, Clone)]
pub struct ScanReport {
    pub scan_id: ScanId,
    pub project_id: Option<ProjectId>,
    pub generated_at: Timestamp,
    pub vulnerabilities: Vec<Vulnerability>,
}

#[derive(Debug, Clone)]
pub struct ReportOutput {
    pub html: String,
    pub json: String,
}

impl ScanReport {
    pub fn new(
        scan_id: ScanId,
        project_id: Option<ProjectId>,
        generated_at: Timestamp,
        vulnerabilities: Vec<Vulnerability>,
    ) -> Self {
        Self {
            scan_id,
            project_id,
            generated_at,
            vulnerabilities,
        }
    }
}
