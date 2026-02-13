use criterion::{black_box, criterion_group, criterion_main, Criterion};

use domain::ast::AstNode;
use domain::rules::types::ScanContext;
use domain::rules::{SqlInjectionRule, XssRule};
use domain::services::StaticAnalyzerService;
use domain::value_objects::{ProjectId, ScanId, SourceLocation};

fn loc() -> SourceLocation {
    SourceLocation {
        file_path: "bench.js".into(),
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

fn build_ast(repetitions: usize) -> AstNode {
    let mut body = Vec::with_capacity(repetitions);
    for _ in 0..repetitions {
        let stmt = call(
            member(ident("res"), "send"),
            vec![member(member(ident("req"), "query"), "id")],
        );
        body.push(stmt);
    }

    AstNode::Program { body }
}

fn bench_static_analyzer(c: &mut Criterion) {
    let analyzer = StaticAnalyzerService::new(vec![
        Box::new(SqlInjectionRule),
        Box::new(XssRule),
    ]);

    let ast = build_ast(200);
    let ctx = ScanContext {
        scan_id: ScanId::from_bytes([1; 16]),
        project_id: ProjectId::from_bytes([2; 16]),
        ruleset_version: "RULESET_1",
    };

    c.bench_function("static_analyzer_200", |b| {
        b.iter(|| analyzer.analyze_file(black_box(&ast), black_box(&ctx)))
    });
}

criterion_group!(benches, bench_static_analyzer);
criterion_main!(benches);
