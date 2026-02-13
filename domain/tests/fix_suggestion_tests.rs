use domain::fixes::suggestion_for_attack;
use domain::value_objects::AttackType;

#[test]
fn sql_injection_has_fix_suggestion() {
    let suggestion = suggestion_for_attack(AttackType::SqlInjection);
    assert!(suggestion.confidence100 > 0);
    assert!(suggestion.title.to_lowercase().contains("parameter"));
}

#[test]
fn csrf_has_fix_suggestion() {
    let suggestion = suggestion_for_attack(AttackType::Csrf);
    assert!(suggestion.title.to_lowercase().contains("csrf"));
}
