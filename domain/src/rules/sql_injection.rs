extern crate alloc;

use alloc::vec::Vec;

use crate::{
    analysis::{member_chain::extract_member_chain, taint::TaintState},
    ast::AstNode,
    value_objects::{AttackType, CodeLocation, Severity},
};

use super::{rule::VulnerabilityRule, types::ScanContext, types::VulnerabilityDescriptor};

pub struct SqlInjectionRule;

impl SqlInjectionRule {
    fn callee_is_sql_sink(callee: &AstNode) -> bool {
        if let Some(chain) = extract_member_chain(callee) {
            if let Some(last) = chain.props.last() {
                return matches!(last.as_str(), "query" | "execute" | "exec");
            }
        }

        matches!(
            callee,
            AstNode::Identifier { name, .. }
                if name == "query" || name == "execute" || name == "exec"
        )
    }
}

impl VulnerabilityRule for SqlInjectionRule {
    fn check(
        &self,
        node: &AstNode,
        taint: &TaintState,
        _ctx: &ScanContext,
    ) -> Vec<VulnerabilityDescriptor> {
        let mut out = Vec::new();

        if let AstNode::CallExpr {
            callee,
            arguments,
            location,
        } = node
        {
            if Self::callee_is_sql_sink(callee) {
                let tainted = arguments.iter().any(|arg| taint.is_tainted_expr(arg));
                if tainted {
                    out.push(VulnerabilityDescriptor {
                        attack_type: AttackType::SqlInjection,
                        severity: Severity::High,
                        location: CodeLocation::new(
                            location.file_path.clone(),
                            location.start_line,
                            location.start_column,
                            "SQL sink called with tainted data".into(),
                        ),
                        evidence: "Tainted input flows into SQL sink (query/execute/exec)".into(),
                        taint_flow: None,
                    });
                }
            }
        }

        out
    }
}
