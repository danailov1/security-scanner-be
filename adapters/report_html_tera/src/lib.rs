use async_trait::async_trait;
use serde::Serialize;
use tera::{Context, Tera};
use uuid::Uuid;

use application::errors::ReportError;
use application::ports::outbound::report_generator::ReportGenerator;
use application::reports::ScanReport;

const TEMPLATE: &str = r#"
<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>Scan Report</title>
  <style>
    body { font-family: Arial, sans-serif; margin: 24px; }
    h1 { margin-bottom: 0; }
    .meta { color: #555; margin-bottom: 20px; }
    table { border-collapse: collapse; width: 100%; }
    th, td { border: 1px solid #ddd; padding: 8px; text-align: left; }
    th { background: #f4f4f4; }
    .sev-critical { color: #b00020; font-weight: bold; }
    .sev-high { color: #d84315; font-weight: bold; }
    .sev-medium { color: #ef6c00; }
    .sev-low { color: #2e7d32; }
    .sev-info { color: #0277bd; }
  </style>
</head>
<body>
  <h1>Scan Report</h1>
  <div class="meta">
    <div>Scan ID: {{ scan_id }}</div>
    <div>Project ID: {{ project_id | default(value="") }}</div>
    <div>Generated: {{ generated_at_ms }}</div>
    <div>Total vulnerabilities: {{ vulnerabilities | length }}</div>
  </div>

  <table>
    <thead>
      <tr>
        <th>ID</th>
        <th>Attack</th>
        <th>Severity</th>
        <th>Detection</th>
        <th>File</th>
        <th>Line</th>
        <th>Evidence</th>
      </tr>
    </thead>
    <tbody>
    {% for v in vulnerabilities %}
      <tr>
        <td>{{ v.id }}</td>
        <td>{{ v.attack_type }}</td>
        <td class="{{ v.severity_class }}">{{ v.severity }}</td>
        <td>{{ v.detection_method }}</td>
        <td>{{ v.file_path }}</td>
        <td>{{ v.line }}</td>
        <td>{{ v.evidence }}</td>
      </tr>
    {% endfor %}
    </tbody>
  </table>
</body>
</html>
"#;

pub struct TeraReportGenerator {
    tera: Tera,
}

impl TeraReportGenerator {
    pub fn new() -> Result<Self, ReportError> {
        let mut tera = Tera::default();
        tera.add_raw_template("report.html", TEMPLATE)
            .map_err(|err| ReportError(err.to_string()))?;
        Ok(Self { tera })
    }
}

#[async_trait]
impl ReportGenerator for TeraReportGenerator {
    async fn generate_html(&self, report: &ScanReport) -> Result<String, ReportError> {
        let view = ReportView::from_report(report);
        let mut ctx = Context::new();
        ctx.insert("scan_id", &view.scan_id);
        ctx.insert("project_id", &view.project_id);
        ctx.insert("generated_at_ms", &view.generated_at_ms);
        ctx.insert("vulnerabilities", &view.vulnerabilities);

        self.tera
            .render("report.html", &ctx)
            .map_err(|err| ReportError(err.to_string()))
    }

    async fn generate_json(&self, report: &ScanReport) -> Result<String, ReportError> {
        let view = ReportView::from_report(report);
        serde_json::to_string_pretty(&view).map_err(|err| ReportError(err.to_string()))
    }
}

#[derive(Debug, Serialize)]
struct ReportView {
    scan_id: String,
    project_id: Option<String>,
    generated_at_ms: i64,
    vulnerabilities: Vec<VulnView>,
}

#[derive(Debug, Serialize)]
struct VulnView {
    id: String,
    scan_id: String,
    project_id: String,
    attack_type: String,
    severity: String,
    severity_class: String,
    detection_method: String,
    file_path: String,
    line: u32,
    column: u32,
    snippet: String,
    evidence: String,
    detected_at_ms: i64,
    fix_title: Option<String>,
    fix_description: Option<String>,
    fix_diff: Option<String>,
    cwe_id: Option<String>,
    cvss_score100: Option<i32>,
    metadata_json: Option<String>,
}

impl ReportView {
    fn from_report(report: &ScanReport) -> Self {
        let vulnerabilities = report
            .vulnerabilities
            .iter()
            .map(|v| VulnView {
                id: Uuid::from_bytes(*v.id().as_bytes()).to_string(),
                scan_id: Uuid::from_bytes(*v.scan_id().as_bytes()).to_string(),
                project_id: Uuid::from_bytes(*v.project_id().as_bytes()).to_string(),
                attack_type: v.attack_type().as_stable_str().to_string(),
                severity: v.severity().as_stable_str().to_string(),
                severity_class: severity_class(v.severity().as_stable_str()),
                detection_method: v.detection_method().as_stable_str().to_string(),
                file_path: v.location().file_path.clone(),
                line: v.location().line,
                column: v.location().column,
                snippet: v.location().snippet.clone(),
                evidence: v.evidence().to_string(),
                detected_at_ms: v.detected_at().as_millis(),
                fix_title: v.fix_title().map(|s| s.to_string()),
                fix_description: v.fix_description().map(|s| s.to_string()),
                fix_diff: v.fix_diff().map(|s| s.to_string()),
                cwe_id: v.cwe_id().map(|s| s.to_string()),
                cvss_score100: v.cvss_score100(),
                metadata_json: v.metadata_json().map(|s| s.to_string()),
            })
            .collect();

        Self {
            scan_id: Uuid::from_bytes(*report.scan_id.as_bytes()).to_string(),
            project_id: report
                .project_id
                .map(|id| Uuid::from_bytes(*id.as_bytes()).to_string()),
            generated_at_ms: report.generated_at.as_millis(),
            vulnerabilities,
        }
    }
}

fn severity_class(severity: &str) -> String {
    match severity {
        "CRITICAL" => "sev-critical",
        "HIGH" => "sev-high",
        "MEDIUM" => "sev-medium",
        "LOW" => "sev-low",
        "INFO" => "sev-info",
        _ => "",
    }
    .to_string()
}
