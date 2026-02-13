extern crate alloc;

use alloc::{string::String, vec::Vec};

use crate::ast::AstNode;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MemberChain {
    pub root_ident: String,
    pub props: Vec<String>,
}

pub fn extract_member_chain(node: &AstNode) -> Option<MemberChain> {
    let mut props: Vec<String> = Vec::new();
    let mut cur = node;

    loop {
        match cur {
            AstNode::MemberExpr { object, property, .. } => {
                props.push(property.clone());
                cur = object.as_ref();
            }
            AstNode::Identifier { name, .. } => {
                props.reverse();
                return Some(MemberChain {
                    root_ident: name.clone(),
                    props,
                });
            }
            _ => return None,
        }
    }
}
