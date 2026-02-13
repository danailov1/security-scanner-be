use domain::analysis::{
    member_chain::extract_member_chain,
    taint::{TaintInfo, TaintSource, TaintState},
};
use domain::ast::AstNode;
use domain::rules::{types::ScanContext, VulnerabilityRule, XssRule};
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

#[test]
fn member_chain_extracts_req_query_id() {
    let node = member(member(ident("req"), "query"), "id");
    let chain = extract_member_chain(&node).expect("expected member chain");
    assert_eq!(chain.root_ident, "req");
    assert_eq!(chain.props, vec!["query".to_string(), "id".to_string()]);
}

#[test]
fn taint_source_recognizes_req_query() {
    let node = member(member(ident("req"), "query"), "id");
    let taint = TaintState::new();
    assert!(taint.is_tainted_expr(&node));
}

#[test]
fn xss_rule_detects_res_send_tainted() {
    let mut taint = TaintState::new();
    taint.mark_var_tainted(
        "x",
        TaintInfo {
            source: TaintSource::HttpRequest,
            at: loc(),
        },
    );

    let node = call(member(ident("res"), "send"), vec![ident("x")]);
    let ctx = ScanContext {
        scan_id: ScanId::from_bytes([0; 16]),
        project_id: ProjectId::from_bytes([1; 16]),
        ruleset_version: "RULESET_1",
    };

    let rule = XssRule;
    let res = rule.check(&node, &taint, &ctx);

    assert_eq!(res.len(), 1);
    assert_eq!(res[0].attack_type, AttackType::Xss);
}

#[test]
fn taint_state_scopes_are_isolated() {
    let mut taint = TaintState::new();
    taint.mark_var_tainted(
        "outer",
        TaintInfo {
            source: TaintSource::HttpRequest,
            at: loc(),
        },
    );

    taint.enter_scope();
    taint.mark_var_tainted(
        "inner",
        TaintInfo {
            source: TaintSource::HttpRequest,
            at: loc(),
        },
    );

    assert!(taint.lookup_var("inner").is_some());
    taint.exit_scope();
    assert!(taint.lookup_var("inner").is_none());
    assert!(taint.lookup_var("outer").is_some());
}
