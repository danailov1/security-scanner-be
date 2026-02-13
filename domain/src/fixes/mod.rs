extern crate alloc;

use alloc::string::String;

use crate::{entities::Vulnerability, value_objects::AttackType};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FixSuggestion {
    pub title: String,
    pub description: String,
    pub diff: String,
    pub confidence100: i32,
}

pub fn suggestion_for_attack(attack: AttackType) -> FixSuggestion {
    match attack {
        AttackType::SqlInjection => FixSuggestion {
            title: "Use parameterized queries".into(),
            description: "Avoid string concatenation in SQL. Use prepared statements with bound parameters.".into(),
            diff: "// Before: db.query(`SELECT * FROM users WHERE id = ${id}`)\n// After: db.query('SELECT * FROM users WHERE id = $1', [id])".into(),
            confidence100: 85,
        },
        AttackType::Xss => FixSuggestion {
            title: "Escape untrusted output".into(),
            description: "Encode or escape untrusted data before inserting it into HTML or responses.".into(),
            diff: "// Before: res.send(userInput)\n// After: res.send(escapeHtml(userInput))".into(),
            confidence100: 80,
        },
        AttackType::CommandInjection => FixSuggestion {
            title: "Avoid shell execution".into(),
            description: "Use execFile/spawn with fixed arguments or whitelist input; avoid concatenating shell commands.".into(),
            diff: "// Before: exec(`rm -rf ${path}`)\n// After: execFile('rm', ['-rf', safePath])".into(),
            confidence100: 80,
        },
        AttackType::PathTraversal => FixSuggestion {
            title: "Normalize and restrict paths".into(),
            description: "Resolve paths against a trusted base directory and reject path traversal sequences.".into(),
            diff: "// Before: fs.readFile(req.query.file)\n// After: fs.readFile(path.join(BASE_DIR, safeFile))".into(),
            confidence100: 75,
        },
        AttackType::Csrf => FixSuggestion {
            title: "Add CSRF protection".into(),
            description: "Require a CSRF token for state-changing requests and verify it server-side.".into(),
            diff: "// Example: app.use(csurf());\n// Require token in POST/PUT/DELETE".into(),
            confidence100: 70,
        },
    }
}

pub fn suggestion_for_vulnerability(vuln: &Vulnerability) -> FixSuggestion {
    suggestion_for_attack(vuln.attack_type())
}
