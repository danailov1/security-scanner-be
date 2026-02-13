extern crate alloc;

use alloc::vec::Vec;

use crate::{
    analysis::{member_chain::extract_member_chain, taint::TaintState},
    ast::AstNode,
    value_objects::{AttackType, CodeLocation, Severity},
};

use super::{rule::VulnerabilityRule, types::{ScanContext, VulnerabilityDescriptor}};

pub struct XssRule;

impl XssRule {
    fn callee_is_http_write_sink(callee: &AstNode) -> bool {
        if let Some(chain) = extract_member_chain(callee) {
            if !chain.props.is_empty() {
                let last = chain.props.last().unwrap().as_str();
                return matches!(last, "send" | "write");
            }
        }

        matches!(callee, AstNode::Identifier { name, .. } if name == "send" || name == "write")
    }

    fn is_innerhtml_assign(left: &AstNode) -> bool {
        if let Some(chain) = extract_member_chain(left) {
            return chain
                .props
                .last()
                .map(|prop| prop == "innerHTML")
                .unwrap_or(false);
        }
        false
    }
}

impl VulnerabilityRule for XssRule {
    fn check(
        &self,
        node: &AstNode,
        taint: &TaintState,
        _ctx: &ScanContext,
    ) -> Vec<VulnerabilityDescriptor> {
        let mut out = Vec::new();

        match node {
            AstNode::CallExpr {
                callee,
                arguments,
                location,
            } => {
                if Self::callee_is_http_write_sink(callee)
                    && arguments.iter().any(|arg| taint.is_tainted_expr(arg))
                {
                    out.push(VulnerabilityDescriptor {
                        attack_type: AttackType::Xss,
                        severity: Severity::High,
                        location: CodeLocation::new(
                            location.file_path.clone(),
                            location.start_line,
                            location.start_column,
                            "HTTP response sink called with tainted data".into(),
                        ),
                        evidence: "Tainted input written to HTTP response (send/write)".into(),
                        taint_flow: None,
                    });
                }
            }
            AstNode::AssignExpr { left, right, location } => {
                if Self::is_innerhtml_assign(left) && taint.is_tainted_expr(right) {
                    out.push(VulnerabilityDescriptor {
                        attack_type: AttackType::Xss,
                        severity: Severity::High,
                        location: CodeLocation::new(
                            location.file_path.clone(),
                            location.start_line,
                            location.start_column,
                            "innerHTML assigned from tainted data".into(),
                        ),
                        evidence: "Tainted input assigned to innerHTML".into(),
                        taint_flow: None,
                    });
                }
            }
            _ => {}
        }

        out
    }
}
