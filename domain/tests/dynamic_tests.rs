use domain::dynamic::{analyze_response, payloads_for, HttpResponseLite};
use domain::value_objects::AttackType;

#[test]
fn payloads_exist_for_xss() {
    let payloads = payloads_for(AttackType::Xss);
    assert!(!payloads.is_empty());
}

#[test]
fn response_analyzer_reflection_detects_payload() {
    let payloads = payloads_for(AttackType::Xss);
    let payload = payloads.first().expect("payload");
    let resp = HttpResponseLite {
        status_code: 200,
        body: format!("hello {}", payload.value),
        elapsed_ms: 100,
    };

    let result = analyze_response(payload, &resp, None);
    assert!(result.success);
    assert!(result.confidence100 >= 80);
}
