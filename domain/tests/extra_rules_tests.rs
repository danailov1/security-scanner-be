use domain::analysis::taint::TaintState;
use domain::ast::AstNode;
use domain::rules::{
    CommandInjectionRule, PathTraversalRule, ScanContext, VulnerabilityRule,
};
use domain::value_objects::{AttackType, ProjectId, ScanId, SourceLocation};

fn loc() -> SourceLocation {
    SourceLocation {
        file_path: "test.js".into(),
        start_line: 1,
        start_column: 1,
        end_line: 1,
        end_column: 1,
    }
}

fn ident(name: &str) -> AstNode {
    AstNode::Identifier {
        name: name.into(),
        location: loc(),
    }
}

fn member(object: AstNode, property: &str) -> AstNode {
    AstNode::MemberExpr {
        object: Box::new(object),
        property: property.into(),
        computed: false,
        location: loc(),
    }
}

fn call(callee: AstNode, arguments: Vec<AstNode>) -> AstNode {
    AstNode::CallExpr {
        callee: Box::new(callee),
        arguments,
        location: loc(),
    }
}

fn ctx() -> ScanContext {
    ScanContext {
        scan_id: ScanId::from_bytes([0; 16]),
        project_id: ProjectId::from_bytes([1; 16]),
        ruleset_version: "RULESET_1",
    }
}

#[test]
fn command_injection_detects_exec_with_taint() {
    let taint = TaintState::new();
    let node = call(
        ident("exec"),
        vec![member(member(ident("req"), "body"), "cmd")],
    );

    let rule = CommandInjectionRule;
    let res = rule.check(&node, &taint, &ctx());

    assert_eq!(res.len(), 1);
    assert_eq!(res[0].attack_type, AttackType::CommandInjection);
}

#[test]
fn path_traversal_detects_read_file_with_taint() {
    let taint = TaintState::new();
    let node = call(
        member(ident("fs"), "readFile"),
        vec![member(member(ident("req"), "params"), "file")],
    );

    let rule = PathTraversalRule;
    let res = rule.check(&node, &taint, &ctx());

    assert_eq!(res.len(), 1);
    assert_eq!(res[0].attack_type, AttackType::PathTraversal);
}
