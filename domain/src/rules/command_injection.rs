extern crate alloc;

use alloc::vec::Vec;

use crate::{
    analysis::{member_chain::extract_member_chain, taint::TaintState},
    ast::AstNode,
    value_objects::{AttackType, CodeLocation, Severity},
};

use super::{rule::VulnerabilityRule, types::ScanContext, types::VulnerabilityDescriptor};

pub struct CommandInjectionRule;

impl CommandInjectionRule {
    fn callee_is_command_sink(callee: &AstNode) -> bool {
        if let Some(chain) = extract_member_chain(callee) {
            if let Some(last) = chain.props.last() {
                return matches!(
                    last.as_str(),
                    "exec" | "execSync" | "spawn" | "spawnSync" | "execFile" | "execFileSync"
                );
            }
        }

        matches!(
            callee,
            AstNode::Identifier { name, .. }
                if matches!(
                    name.as_str(),
                    "exec" | "execSync" | "spawn" | "spawnSync" | "execFile" | "execFileSync"
                )
        )
    }
}

impl VulnerabilityRule for CommandInjectionRule {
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
            if Self::callee_is_command_sink(callee)
                && arguments.iter().any(|arg| taint.is_tainted_expr(arg))
            {
                out.push(VulnerabilityDescriptor {
                    attack_type: AttackType::CommandInjection,
                    severity: Severity::High,
                    location: CodeLocation::new(
                        location.file_path.clone(),
                        location.start_line,
                        location.start_column,
                        "Command execution called with tainted data".into(),
                    ),
                    evidence: "Tainted input flows into command execution sink".into(),
                    taint_flow: None,
                });
            }
        }

        out
    }
}
