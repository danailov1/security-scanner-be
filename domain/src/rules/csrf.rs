extern crate alloc;

use alloc::vec::Vec;

use crate::{
    analysis::member_chain::extract_member_chain,
    analysis::taint::TaintState,
    ast::AstNode,
    value_objects::{AttackType, CodeLocation, Severity},
};

use super::{rule::VulnerabilityRule, types::ScanContext, types::VulnerabilityDescriptor};

pub struct CsrfRule;

impl CsrfRule {
    fn is_state_changing_route(callee: &AstNode) -> bool {
        if let Some(chain) = extract_member_chain(callee) {
            if let Some(last) = chain.props.last() {
                return matches!(last.as_str(), "post" | "put" | "delete" | "patch");
            }
        }
        false
    }

    fn has_csrf_middleware(args: &[AstNode]) -> bool {
        args.iter().any(|arg| contains_csrf_identifier(arg))
    }
}

impl VulnerabilityRule for CsrfRule {
    fn check(
        &self,
        node: &AstNode,
        _taint: &TaintState,
        _ctx: &ScanContext,
    ) -> Vec<VulnerabilityDescriptor> {
        let mut out = Vec::new();

        if let AstNode::CallExpr {
            callee,
            arguments,
            location,
        } = node
        {
            if Self::is_state_changing_route(callee) && !Self::has_csrf_middleware(arguments) {
                out.push(VulnerabilityDescriptor {
                    attack_type: AttackType::Csrf,
                    severity: Severity::Medium,
                    location: CodeLocation::new(
                        location.file_path.clone(),
                        location.start_line,
                        location.start_column,
                        "State-changing route without CSRF middleware".into(),
                    ),
                    evidence: "No CSRF middleware detected on state-changing route".into(),
                    taint_flow: None,
                });
            }
        }

        out
    }
}

fn contains_csrf_identifier(node: &AstNode) -> bool {
    let mut found = false;
    node.visit(&mut |n| match n {
        AstNode::Identifier { name, .. } => {
            if name.to_ascii_lowercase().contains("csrf") {
                found = true;
            }
        }
        AstNode::MemberExpr { property, .. } => {
            if property.to_ascii_lowercase().contains("csrf") {
                found = true;
            }
        }
        _ => {}
    });
    found
}
