extern crate alloc;

use alloc::string::String;

use super::payload::{Payload, PayloadDetection};

#[derive(Debug, Clone)]
pub struct HttpResponseLite {
    pub status_code: u16,
    pub body: String,
    pub elapsed_ms: i64,
}

#[derive(Debug, Clone)]
pub struct AnalysisResult {
    pub success: bool,
    pub confidence100: i32,
    pub evidence: String,
}

pub fn analyze_response(
    payload: &Payload,
    resp: &HttpResponseLite,
    baseline_elapsed_ms: Option<i64>,
) -> AnalysisResult {
    match payload.detect {
        PayloadDetection::Reflection => {
            let ok = resp.body.contains(&payload.value);
            AnalysisResult {
                success: ok,
                confidence100: if ok { 90 } else { 0 },
                evidence: if ok {
                    "Payload reflected in response body".into()
                } else {
                    "".into()
                },
            }
        }
        PayloadDetection::SqlError => {
            let patterns: [&str; 7] = [
                "SQL syntax",
                "mysql_fetch",
                "PostgreSQL",
                "ORA-",
                "SQLite",
                "Unclosed quotation",
                "OLE DB Provider",
            ];
            let ok = patterns.iter().any(|p| resp.body.contains(p));
            AnalysisResult {
                success: ok,
                confidence100: if ok { 95 } else { 0 },
                evidence: if ok {
                    "SQL error signature detected".into()
                } else {
                    "".into()
                },
            }
        }
        PayloadDetection::TimeBased => {
            let Some(base) = baseline_elapsed_ms else {
                return AnalysisResult {
                    success: false,
                    confidence100: 0,
                    evidence: "No baseline for time-based detection".into(),
                };
            };
            let ok = resp.elapsed_ms > base + 1500;
            AnalysisResult {
                success: ok,
                confidence100: if ok { 80 } else { 0 },
                evidence: if ok {
                    "Response time increased beyond threshold".into()
                } else {
                    "".into()
                },
            }
        }
        PayloadDetection::BooleanDiff => AnalysisResult {
            success: false,
            confidence100: 0,
            evidence: "Boolean diff handled in application".into(),
        },
    }
}
