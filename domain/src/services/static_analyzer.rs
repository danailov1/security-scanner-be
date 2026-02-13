extern crate alloc;

use alloc::{boxed::Box, vec::Vec};

use crate::{analysis::taint::TaintState, ast::AstNode};
use crate::rules::{rule::VulnerabilityRule, types::{ScanContext, VulnerabilityDescriptor}};

pub struct StaticAnalyzerService {
    rules: Vec<Box<dyn VulnerabilityRule>>,
}

impl StaticAnalyzerService {
    pub fn new(rules: Vec<Box<dyn VulnerabilityRule>>) -> Self {
        Self { rules }
    }

    pub fn analyze_file(&self, ast: &AstNode, ctx: &ScanContext) -> Vec<VulnerabilityDescriptor> {
        let mut taint = TaintState::new();
        let mut out = Vec::new();

        self.analyze_node(ast, ctx, &mut taint, &mut out);
        out
    }

    fn analyze_node(
        &self,
        node: &AstNode,
        ctx: &ScanContext,
        taint: &mut TaintState,
        out: &mut Vec<VulnerabilityDescriptor>,
    ) {
        match node {
            AstNode::FunctionDecl { body, .. } => {
                taint.enter_scope();

                for stmt in body {
                    stmt.visit(&mut |n| taint.process_stmt(n));
                }

                for stmt in body {
                    stmt.visit(&mut |n| {
                        for rule in &self.rules {
                            let mut res = rule.check(n, taint, ctx);
                            out.append(&mut res);
                        }
                    });
                }

                for stmt in body {
                    self.analyze_node(stmt, ctx, taint, out);
                }

                taint.exit_scope();
            }
            _ => {
                node.visit(&mut |n| {
                    if let AstNode::FunctionDecl { .. } = n {
                        self.analyze_node(n, ctx, taint, out);
                    }
                });
            }
        }
    }
}
