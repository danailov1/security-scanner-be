use application::ports::outbound::id_generator::IdGenerator;
use domain::value_objects::{ProjectId, ScanId, VulnerabilityId};
use uuid::Uuid;

pub struct UuidIdGenerator;

impl UuidIdGenerator {
    pub fn new() -> Self {
        Self
    }

    fn new_bytes() -> [u8; 16] {
        *Uuid::new_v4().as_bytes()
    }
}

impl IdGenerator for UuidIdGenerator {
    fn new_scan_id(&self) -> ScanId {
        ScanId::from_bytes(Self::new_bytes())
    }

    fn new_project_id(&self) -> ProjectId {
        ProjectId::from_bytes(Self::new_bytes())
    }

    fn new_vulnerability_id(&self) -> VulnerabilityId {
        VulnerabilityId::from_bytes(Self::new_bytes())
    }
}
