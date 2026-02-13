extern crate alloc;

use alloc::{collections::BTreeMap, string::String, vec::Vec};
use alloc::string::ToString;
use alloc::vec;

use crate::{ast::AstNode, value_objects::SourceLocation};

use super::member_chain::extract_member_chain;

#[derive(Debug, Clone)]
pub struct TaintInfo {
    pub source: TaintSource,
    pub at: SourceLocation,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TaintSource {
    HttpRequest,
}

#[derive(Debug, Clone)]
pub struct TaintState {
    scopes: Vec<BTreeMap<String, TaintInfo>>,
}

impl TaintState {
    pub fn new() -> Self {
        Self {
            scopes: vec![BTreeMap::new()],
        }
    }

    pub fn enter_scope(&mut self) {
        self.scopes.push(BTreeMap::new());
    }

    pub fn exit_scope(&mut self) {
        if self.scopes.len() > 1 {
            self.scopes.pop();
        }
    }

    pub fn mark_var_tainted(&mut self, name: &str, info: TaintInfo) {
        if let Some(scope) = self.scopes.last_mut() {
            scope.insert(name.to_string(), info);
        }
    }

    pub fn lookup_var(&self, name: &str) -> Option<&TaintInfo> {
        for scope in self.scopes.iter().rev() {
            if let Some(info) = scope.get(name) {
                return Some(info);
            }
        }
        None
    }

    pub fn is_tainted_expr(&self, node: &AstNode) -> bool {
        if self.is_http_request_source(node) {
            return true;
        }

        match node {
            AstNode::Identifier { name, .. } => self.lookup_var(name).is_some(),
            AstNode::BinaryExpr { left, right, .. } => {
                self.is_tainted_expr(left) || self.is_tainted_expr(right)
            }
            AstNode::TemplateLiteral { parts, .. } => {
                parts.iter().any(|part| self.is_tainted_expr(part))
            }
            AstNode::CallExpr { arguments, .. } => {
                arguments.iter().any(|arg| self.is_tainted_expr(arg))
            }
            AstNode::MemberExpr { object, .. } => self.is_tainted_expr(object),
            _ => false,
        }
    }

    fn is_http_request_source(&self, node: &AstNode) -> bool {
        let chain = match extract_member_chain(node) {
            Some(chain) => chain,
            None => return false,
        };

        let root_ok = chain.root_ident == "req" || chain.root_ident == "request";
        if !root_ok || chain.props.is_empty() {
            return false;
        }

        matches!(
            chain.props[0].as_str(),
            "query" | "params" | "body" | "cookies"
        )
    }

    pub fn process_stmt(&mut self, node: &AstNode) {
        match node {
            AstNode::FunctionDecl { .. } => {
                // Analyzer controls scope entry/exit while traversing.
            }
            AstNode::VarDecl { name, init, location } => {
                if let Some(expr) = init {
                    if self.is_tainted_expr(expr) {
                        self.mark_var_tainted(
                            name,
                            TaintInfo {
                                source: TaintSource::HttpRequest,
                                at: location.clone(),
                            },
                        );
                    }
                }
            }
            AstNode::AssignExpr { left, right, location } => {
                if let AstNode::Identifier { name, .. } = left.as_ref() {
                    if self.is_tainted_expr(right) {
                        self.mark_var_tainted(
                            name,
                            TaintInfo {
                                source: TaintSource::HttpRequest,
                                at: location.clone(),
                            },
                        );
                    }
                }
            }
            _ => {}
        }
    }
}
