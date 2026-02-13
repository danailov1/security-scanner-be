use domain::analysis::taint::TaintState;
use domain::ast::AstNode;
use domain::rules::{CsrfRule, ScanContext, VulnerabilityRule};
use domain::value_objects::{AttackType, ProjectId, ScanId, SourceLocation};

fn loc() -> SourceLocation {
    SourceLocation {
        file_path: "app.js".into(),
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
fn csrf_rule_flags_state_changing_route_without_middleware() {
    let taint = TaintState::new();
    let node = call(member(ident("app"), "post"), vec![ident("handler")]);

    let rule = CsrfRule;
    let res = rule.check(&node, &taint, &ctx());

    assert_eq!(res.len(), 1);
    assert_eq!(res[0].attack_type, AttackType::Csrf);
}

#[test]
fn csrf_rule_ignores_routes_with_csurf() {
    let taint = TaintState::new();
    let node = call(
        member(ident("app"), "post"),
        vec![call(ident("csurf"), vec![]), ident("handler")],
    );

    let rule = CsrfRule;
    let res = rule.check(&node, &taint, &ctx());

    assert!(res.is_empty());
}
