extern crate alloc;

use alloc::{string::String, vec::Vec};

use crate::value_objects::{AttackType, CodeLocation, ProjectId, ScanId, Severity};

#[derive(Debug, Clone)]
pub struct VulnerabilityDescriptor {
    pub attack_type: AttackType,
    pub severity: Severity,
    pub location: CodeLocation,
    pub evidence: String,
    pub taint_flow: Option<Vec<String>>,
}

#[derive(Debug, Clone, Copy)]
pub struct ScanContext {
    pub scan_id: ScanId,
    pub project_id: ProjectId,
    pub ruleset_version: &'static str,
}
