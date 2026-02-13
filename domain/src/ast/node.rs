extern crate alloc;

use alloc::{boxed::Box, string::String, vec::Vec};

use crate::value_objects::SourceLocation;

#[derive(Debug, Clone, PartialEq)]
pub enum AstNode {
    Program { body: Vec<AstNode> },

    FunctionDecl {
        name: Option<String>,
        params: Vec<String>,
        body: Vec<AstNode>,
        location: SourceLocation,
    },

    CallExpr {
        callee: Box<AstNode>,
        arguments: Vec<AstNode>,
        location: SourceLocation,
    },

    BinaryExpr {
        op: BinaryOp,
        left: Box<AstNode>,
        right: Box<AstNode>,
        location: SourceLocation,
    },

    Literal {
        value: LiteralValue,
        location: SourceLocation,
    },

    Identifier {
        name: String,
        location: SourceLocation,
    },

    VarDecl {
        name: String,
        init: Option<Box<AstNode>>,
        location: SourceLocation,
    },

    AssignExpr {
        left: Box<AstNode>,
        right: Box<AstNode>,
        location: SourceLocation,
    },

    MemberExpr {
        object: Box<AstNode>,
        property: String,
        computed: bool,
        location: SourceLocation,
    },

    TemplateLiteral {
        parts: Vec<AstNode>,
        location: SourceLocation,
    },

    Unknown {
        kind: String,
        children: Vec<AstNode>,
        location: SourceLocation,
    },
}

#[derive(Debug, Clone, PartialEq)]
pub enum BinaryOp {
    Plus,
    Minus,
    Concat,
    Eq,
    Neq,
    And,
    Or,
}

#[derive(Debug, Clone, PartialEq)]
pub enum LiteralValue {
    String(String),
    NumberI64(i64),
    Bool(bool),
    Null,
}

impl AstNode {
    pub fn visit<F>(&self, f: &mut F)
    where
        F: FnMut(&AstNode),
    {
        f(self);
        match self {
            AstNode::Program { body } => {
                for child in body {
                    child.visit(f);
                }
            }
            AstNode::FunctionDecl { body, .. } => {
                for child in body {
                    child.visit(f);
                }
            }
            AstNode::CallExpr { callee, arguments, .. } => {
                callee.visit(f);
                for arg in arguments {
                    arg.visit(f);
                }
            }
            AstNode::BinaryExpr { left, right, .. } => {
                left.visit(f);
                right.visit(f);
            }
            AstNode::VarDecl { init, .. } => {
                if let Some(init) = init {
                    init.visit(f);
                }
            }
            AstNode::AssignExpr { left, right, .. } => {
                left.visit(f);
                right.visit(f);
            }
            AstNode::MemberExpr { object, .. } => {
                object.visit(f);
            }
            AstNode::TemplateLiteral { parts, .. } => {
                for part in parts {
                    part.visit(f);
                }
            }
            AstNode::Unknown { children, .. } => {
                for child in children {
                    child.visit(f);
                }
            }
            _ => {}
        }
    }
}
