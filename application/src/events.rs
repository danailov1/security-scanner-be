use domain::value_objects::{ProjectId, ScanId, VulnerabilityId};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanEventRecord {
    pub scan_id: ScanIdBytes,
    pub timestamp_ms: i64,
    pub event_type: String,
    pub payload_json: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanIdBytes(pub [u8; 16]);

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProjectIdBytes(pub [u8; 16]);

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VulnerabilityIdBytes(pub [u8; 16]);

impl From<ScanId> for ScanIdBytes {
    fn from(value: ScanId) -> Self {
        Self(*value.as_bytes())
    }
}

impl From<ProjectId> for ProjectIdBytes {
    fn from(value: ProjectId) -> Self {
        Self(*value.as_bytes())
    }
}

impl From<VulnerabilityId> for VulnerabilityIdBytes {
    fn from(value: VulnerabilityId) -> Self {
        Self(*value.as_bytes())
    }
}
