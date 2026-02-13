use async_trait::async_trait;
use std::path::Path;

use application::errors::ParseError;
use application::ports::outbound::code_parser::CodeParser;
use domain::ast::{AstNode, BinaryOp, LiteralValue};
use domain::value_objects::SourceLocation;
use tree_sitter::{Node, Parser};

pub struct TreeSitterJsParser;

impl TreeSitterJsParser {
    pub fn new() -> Self {
        Self
    }
}

#[async_trait]
impl CodeParser for TreeSitterJsParser {
    async fn parse_js(&self, source: &str, file_path: &Path) -> Result<AstNode, ParseError> {
        let mut parser = Parser::new();
        let language = tree_sitter_javascript::LANGUAGE;
        parser
            .set_language(&language.into())
            .map_err(|err| ParseError(err.to_string()))?;

        let tree = parser
            .parse(source, None)
            .ok_or_else(|| ParseError("failed to parse source".into()))?;

        let file_path = file_path.to_string_lossy().to_string();
        Ok(convert_node(tree.root_node(), source, &file_path))
    }
}

fn convert_node(node: Node, source: &str, file_path: &str) -> AstNode {
    match node.kind() {
        "program" => AstNode::Program {
            body: convert_children(node, source, file_path),
        },
        "function_declaration" => {
            let name = node
                .child_by_field_name("name")
                .and_then(|n| node_text(&n, source).ok())
                .map(|s| s.to_string());
            let params = node
                .child_by_field_name("parameters")
                .map(|n| extract_params(n, source))
                .unwrap_or_default();
            let body = node
                .child_by_field_name("body")
                .map(|n| convert_children(n, source, file_path))
                .unwrap_or_default();

            AstNode::FunctionDecl {
                name,
                params,
                body,
                location: location_from(&node, file_path),
            }
        }
        "call_expression" => {
            let callee_node = node
                .child_by_field_name("function")
                .or_else(|| node.child_by_field_name("callee"));
            let callee = callee_node
                .map(|n| convert_node(n, source, file_path))
                .unwrap_or_else(|| unknown_node("missing_callee", node, source, file_path));

            let arguments = node
                .child_by_field_name("arguments")
                .map(|n| convert_children(n, source, file_path))
                .unwrap_or_default();

            AstNode::CallExpr {
                callee: Box::new(callee),
                arguments,
                location: location_from(&node, file_path),
            }
        }
        "binary_expression" => {
            let left = node
                .child_by_field_name("left")
                .map(|n| convert_node(n, source, file_path))
                .unwrap_or_else(|| unknown_node("missing_left", node, source, file_path));
            let right = node
                .child_by_field_name("right")
                .map(|n| convert_node(n, source, file_path))
                .unwrap_or_else(|| unknown_node("missing_right", node, source, file_path));

            AstNode::BinaryExpr {
                op: binary_op_for(&node, source),
                left: Box::new(left),
                right: Box::new(right),
                location: location_from(&node, file_path),
            }
        }
        "string" => AstNode::Literal {
            value: LiteralValue::String(node_text(&node, source).unwrap_or("").to_string()),
            location: location_from(&node, file_path),
        },
        "number" => {
            let text = node_text(&node, source).unwrap_or("0");
            let value = text.parse::<i64>().unwrap_or(0);
            AstNode::Literal {
                value: LiteralValue::NumberI64(value),
                location: location_from(&node, file_path),
            }
        }
        "true" => AstNode::Literal {
            value: LiteralValue::Bool(true),
            location: location_from(&node, file_path),
        },
        "false" => AstNode::Literal {
            value: LiteralValue::Bool(false),
            location: location_from(&node, file_path),
        },
        "null" => AstNode::Literal {
            value: LiteralValue::Null,
            location: location_from(&node, file_path),
        },
        "identifier" | "property_identifier" => AstNode::Identifier {
            name: node_text(&node, source).unwrap_or("").to_string(),
            location: location_from(&node, file_path),
        },
        "variable_declarator" => {
            let name = node
                .child_by_field_name("name")
                .and_then(|n| node_text(&n, source).ok())
                .unwrap_or("")
                .to_string();
            let init = node
                .child_by_field_name("value")
                .map(|n| convert_node(n, source, file_path))
                .map(Box::new);

            AstNode::VarDecl {
                name,
                init,
                location: location_from(&node, file_path),
            }
        }
        "assignment_expression" => {
            let left = node
                .child_by_field_name("left")
                .map(|n| convert_node(n, source, file_path))
                .unwrap_or_else(|| unknown_node("missing_left", node, source, file_path));
            let right = node
                .child_by_field_name("right")
                .map(|n| convert_node(n, source, file_path))
                .unwrap_or_else(|| unknown_node("missing_right", node, source, file_path));

            AstNode::AssignExpr {
                left: Box::new(left),
                right: Box::new(right),
                location: location_from(&node, file_path),
            }
        }
        "member_expression" => {
            let object = node
                .child_by_field_name("object")
                .map(|n| convert_node(n, source, file_path))
                .unwrap_or_else(|| unknown_node("missing_object", node, source, file_path));
            let property_node = node.child_by_field_name("property");
            let property = property_node
                .as_ref()
                .and_then(|n| node_text(n, source).ok())
                .unwrap_or("")
                .to_string();
            let computed = property_node
                .as_ref()
                .map(|n| !matches!(n.kind(), "identifier" | "property_identifier"))
                .unwrap_or(false);

            AstNode::MemberExpr {
                object: Box::new(object),
                property,
                computed,
                location: location_from(&node, file_path),
            }
        }
        "template_string" => {
            let mut parts = Vec::new();
            let mut cursor = node.walk();
            for child in node.named_children(&mut cursor) {
                if child.kind() == "template_substitution" {
                    if let Some(expr) = child.child_by_field_name("expression") {
                        parts.push(convert_node(expr, source, file_path));
                    }
                }
            }

            AstNode::TemplateLiteral {
                parts,
                location: location_from(&node, file_path),
            }
        }
        _ => unknown_node(node.kind(), node, source, file_path),
    }
}

fn convert_children(node: Node, source: &str, file_path: &str) -> Vec<AstNode> {
    let mut cursor = node.walk();
    node.named_children(&mut cursor)
        .map(|child| convert_node(child, source, file_path))
        .collect()
}

fn extract_params(node: Node, source: &str) -> Vec<String> {
    let mut params = Vec::new();
    let mut cursor = node.walk();
    for child in node.named_children(&mut cursor) {
        params.push(extract_param_name(child, source));
    }
    params
}

fn extract_param_name(node: Node, source: &str) -> String {
    match node.kind() {
        "identifier" | "property_identifier" => node_text(&node, source).unwrap_or("").to_string(),
        "assignment_pattern" => node
            .child_by_field_name("left")
            .map(|n| extract_param_name(n, source))
            .unwrap_or_else(|| node_text(&node, source).unwrap_or("").to_string()),
        "rest_pattern" => node
            .child_by_field_name("argument")
            .map(|n| extract_param_name(n, source))
            .unwrap_or_else(|| node_text(&node, source).unwrap_or("").to_string()),
        _ => node_text(&node, source).unwrap_or("").to_string(),
    }
}

fn binary_op_for(node: &Node, source: &str) -> BinaryOp {
    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        let kind = child.kind();
        let text = if kind.len() <= 3 {
            kind
        } else {
            node_text(&child, source).unwrap_or("")
        };

        match text {
            "+" => return BinaryOp::Plus,
            "-" => return BinaryOp::Minus,
            "==" => return BinaryOp::Eq,
            "!=" => return BinaryOp::Neq,
            "&&" => return BinaryOp::And,
            "||" => return BinaryOp::Or,
            _ => {}
        }
    }

    BinaryOp::Concat
}

fn node_text<'a>(node: &Node, source: &'a str) -> Result<&'a str, &'static str> {
    node.utf8_text(source.as_bytes()).map_err(|_| "utf8 error")
}

fn location_from(node: &Node, file_path: &str) -> SourceLocation {
    let start = node.start_position();
    let end = node.end_position();
    SourceLocation {
        file_path: file_path.to_string(),
        start_line: start.row as u32 + 1,
        start_column: start.column as u32 + 1,
        end_line: end.row as u32 + 1,
        end_column: end.column as u32 + 1,
    }
}

fn unknown_node(kind: &str, node: Node, source: &str, file_path: &str) -> AstNode {
    AstNode::Unknown {
        kind: kind.to_string(),
        children: convert_children(node, source, file_path),
        location: location_from(&node, file_path),
    }
}
