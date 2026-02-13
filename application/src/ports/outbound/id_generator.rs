use domain::value_objects::{ProjectId, ScanId, VulnerabilityId};

pub trait IdGenerator: Send + Sync {
    fn new_scan_id(&self) -> ScanId;
    fn new_project_id(&self) -> ProjectId;
    fn new_vulnerability_id(&self) -> VulnerabilityId;
}
