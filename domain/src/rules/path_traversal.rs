extern crate alloc;

use alloc::vec::Vec;

use crate::{
    analysis::{member_chain::extract_member_chain, taint::TaintState},
    ast::AstNode,
    value_objects::{AttackType, CodeLocation, Severity},
};

use super::{rule::VulnerabilityRule, types::ScanContext, types::VulnerabilityDescriptor};

pub struct PathTraversalRule;

impl PathTraversalRule {
    fn callee_is_path_sink(callee: &AstNode) -> bool {
        if let Some(chain) = extract_member_chain(callee) {
            if let Some(last) = chain.props.last() {
                return matches!(
                    last.as_str(),
                    "readFile"
                        | "readFileSync"
                        | "open"
                        | "openSync"
                        | "createReadStream"
                        | "readdir"
                        | "readdirSync"
                        | "writeFile"
                        | "writeFileSync"
                        | "stat"
                        | "statSync"
                );
            }
        }

        matches!(
            callee,
            AstNode::Identifier { name, .. }
                if matches!(
                    name.as_str(),
                    "readFile"
                        | "readFileSync"
                        | "open"
                        | "openSync"
                        | "createReadStream"
                        | "readdir"
                        | "readdirSync"
                        | "writeFile"
                        | "writeFileSync"
                        | "stat"
                        | "statSync"
                )
        )
    }
}

impl VulnerabilityRule for PathTraversalRule {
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
            if Self::callee_is_path_sink(callee)
                && arguments.iter().any(|arg| taint.is_tainted_expr(arg))
            {
                out.push(VulnerabilityDescriptor {
                    attack_type: AttackType::PathTraversal,
                    severity: Severity::Medium,
                    location: CodeLocation::new(
                        location.file_path.clone(),
                        location.start_line,
                        location.start_column,
                        "File system operation called with tainted path".into(),
                    ),
                    evidence: "Tainted input flows into file system path sink".into(),
                    taint_flow: None,
                });
            }
        }

        out
    }
}
