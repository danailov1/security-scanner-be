extern crate alloc;

use alloc::vec::Vec;

use crate::{analysis::taint::TaintState, ast::AstNode};

use super::types::{ScanContext, VulnerabilityDescriptor};

pub trait VulnerabilityRule: Send + Sync {
    fn check(
        &self,
        node: &AstNode,
        taint: &TaintState,
        ctx: &ScanContext,
    ) -> Vec<VulnerabilityDescriptor>;
}
