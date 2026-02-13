use async_trait::async_trait;
use sqlx::{PgPool, Row};
use uuid::Uuid;

use application::errors::StoreError;
use application::ports::outbound::vulnerability_store::VulnerabilityStore;
use domain::entities::{ScanStatus, Vulnerability};
use domain::value_objects::{
    AttackType, CodeLocation, DetectionMethod, ProjectId, ScanId, Severity, Timestamp,
    VulnerabilityId,
};

#[derive(Clone)]
pub struct VulnStorePostgres {
    pool: PgPool,
}

impl VulnStorePostgres {
    pub async fn connect(url: &str) -> Result<Self, StoreError> {
        let pool = PgPool::connect(url)
            .await
            .map_err(|err| StoreError(err.to_string()))?;
        Ok(Self { pool })
    }

    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

#[async_trait]
impl VulnerabilityStore for VulnStorePostgres {
    async fn insert_project(
        &self,
        id: ProjectId,
        name: &str,
        root_path: &str,
        created_at: Timestamp,
    ) -> Result<(), StoreError> {
        let uuid = Uuid::from_bytes(*id.as_bytes());
        sqlx::query(
            "INSERT INTO projects (id, name, root_path, created_at) VALUES ($1, $2, $3, to_timestamp($4 / 1000.0))",
        )
        .bind(uuid)
        .bind(name)
        .bind(root_path)
        .bind(created_at.as_millis())
        .execute(&self.pool)
        .await
        .map_err(|err| StoreError(err.to_string()))?;

        Ok(())
    }

    async fn insert_scan(
        &self,
        id: ScanId,
        project_id: ProjectId,
        started_at: Timestamp,
    ) -> Result<(), StoreError> {
        let scan_uuid = Uuid::from_bytes(*id.as_bytes());
        let project_uuid = Uuid::from_bytes(*project_id.as_bytes());
        let status = scan_status_str(&ScanStatus::InProgress);

        sqlx::query(
            "INSERT INTO scans (id, project_id, status, started_at) VALUES ($1, $2, $3, to_timestamp($4 / 1000.0))",
        )
        .bind(scan_uuid)
        .bind(project_uuid)
        .bind(status)
        .bind(started_at.as_millis())
        .execute(&self.pool)
        .await
        .map_err(|err| StoreError(err.to_string()))?;

        Ok(())
    }

    async fn update_scan_status(
        &self,
        scan_id: ScanId,
        status: ScanStatus,
        completed_at: Option<Timestamp>,
    ) -> Result<(), StoreError> {
        let scan_uuid = Uuid::from_bytes(*scan_id.as_bytes());
        let status_str = scan_status_str(&status);
        let completed_ms = completed_at.map(|ts| ts.as_millis());

        sqlx::query(
            "UPDATE scans SET status = $2, completed_at = CASE WHEN $3 IS NULL THEN NULL ELSE to_timestamp($3 / 1000.0) END WHERE id = $1",
        )
        .bind(scan_uuid)
        .bind(status_str)
        .bind(completed_ms)
        .execute(&self.pool)
        .await
        .map_err(|err| StoreError(err.to_string()))?;

        Ok(())
    }

    async fn insert_vulnerability(&self, vuln: &Vulnerability) -> Result<(), StoreError> {
        let id = Uuid::from_bytes(*vuln.id().as_bytes());
        let scan_id = Uuid::from_bytes(*vuln.scan_id().as_bytes());
        let project_id = Uuid::from_bytes(*vuln.project_id().as_bytes());

        sqlx::query(
            "INSERT INTO vulnerabilities (
                id, scan_id, project_id,
                attack_type, severity, detection_method,
                file_path, line_number, column_number, code_snippet, evidence, detected_at,
                fix_title, fix_description, fix_diff, cwe_id, cvss_score100, metadata_json
            ) VALUES (
                $1, $2, $3,
                $4, $5, $6,
                $7, $8, $9, $10, $11, to_timestamp($12 / 1000.0),
                $13, $14, $15, $16, $17, $18::jsonb
            )",
        )
        .bind(id)
        .bind(scan_id)
        .bind(project_id)
        .bind(vuln.attack_type().as_stable_str())
        .bind(vuln.severity().as_stable_str())
        .bind(vuln.detection_method().as_stable_str())
        .bind(&vuln.location().file_path)
        .bind(vuln.location().line as i32)
        .bind(vuln.location().column as i32)
        .bind(&vuln.location().snippet)
        .bind(vuln.evidence())
        .bind(vuln.detected_at().as_millis())
        .bind(vuln.fix_title())
        .bind(vuln.fix_description())
        .bind(vuln.fix_diff())
        .bind(vuln.cwe_id())
        .bind(vuln.cvss_score100())
        .bind(vuln.metadata_json())
        .execute(&self.pool)
        .await
        .map_err(|err| StoreError(err.to_string()))?;

        Ok(())
    }

    async fn list_vulnerabilities_by_scan(
        &self,
        scan_id: ScanId,
    ) -> Result<Vec<Vulnerability>, StoreError> {
        let scan_uuid = Uuid::from_bytes(*scan_id.as_bytes());

        let rows = sqlx::query(
            "SELECT
                id, scan_id, project_id,
                attack_type, severity, detection_method,
                file_path, line_number, column_number, code_snippet, evidence,
                (EXTRACT(EPOCH FROM detected_at) * 1000)::BIGINT AS detected_ms,
                fix_title, fix_description, fix_diff, cwe_id, cvss_score100,
                metadata_json::text
             FROM vulnerabilities
             WHERE scan_id = $1",
        )
        .bind(scan_uuid)
        .fetch_all(&self.pool)
        .await
        .map_err(|err| StoreError(err.to_string()))?;

        let mut out = Vec::new();
        for row in rows {
            let id: Uuid = row.try_get("id").map_err(row_err)?;
            let scan_id_row: Uuid = row.try_get("scan_id").map_err(row_err)?;
            let project_id: Uuid = row.try_get("project_id").map_err(row_err)?;
            let attack_type: String = row.try_get("attack_type").map_err(row_err)?;
            let severity: String = row.try_get("severity").map_err(row_err)?;
            let detection_method: String = row.try_get("detection_method").map_err(row_err)?;
            let file_path: String = row.try_get("file_path").map_err(row_err)?;
            let line_number: Option<i32> = row.try_get("line_number").map_err(row_err)?;
            let column_number: Option<i32> = row.try_get("column_number").map_err(row_err)?;
            let code_snippet: Option<String> = row.try_get("code_snippet").map_err(row_err)?;
            let evidence: String = row.try_get("evidence").map_err(row_err)?;
            let detected_ms: i64 = row.try_get("detected_ms").map_err(row_err)?;
            let fix_title: Option<String> = row.try_get("fix_title").map_err(row_err)?;
            let fix_description: Option<String> = row.try_get("fix_description").map_err(row_err)?;
            let fix_diff: Option<String> = row.try_get("fix_diff").map_err(row_err)?;
            let cwe_id: Option<String> = row.try_get("cwe_id").map_err(row_err)?;
            let cvss_score100: Option<i32> = row.try_get("cvss_score100").map_err(row_err)?;
            let metadata_json: Option<String> = row.try_get("metadata_json").map_err(row_err)?;

            let attack_type = AttackType::from_stable_str(&attack_type)
                .ok_or_else(|| StoreError("unknown attack_type".into()))?;
            let severity = Severity::from_stable_str(&severity)
                .ok_or_else(|| StoreError("unknown severity".into()))?;
            let detection_method = DetectionMethod::from_stable_str(&detection_method)
                .ok_or_else(|| StoreError("unknown detection_method".into()))?;

            let location = CodeLocation::new(
                file_path,
                line_number.unwrap_or(0) as u32,
                column_number.unwrap_or(0) as u32,
                code_snippet.unwrap_or_default(),
            );

            let mut vuln = Vulnerability::new(
                VulnerabilityId::from_bytes(*id.as_bytes()),
                ScanId::from_bytes(*scan_id_row.as_bytes()),
                ProjectId::from_bytes(*project_id.as_bytes()),
                attack_type,
                severity,
                detection_method,
                location,
                evidence,
                Timestamp::from_millis(detected_ms),
            );

            if let (Some(title), Some(desc), Some(diff)) = (fix_title, fix_description, fix_diff) {
                vuln = vuln.with_fix(title, desc, diff);
            }
            if let Some(cwe) = cwe_id {
                vuln = vuln.with_cwe(cwe);
            }
            if let Some(score) = cvss_score100 {
                vuln = vuln.with_cvss100(score);
            }
            if let Some(json) = metadata_json {
                vuln = vuln.with_metadata_json(json);
            }

            out.push(vuln);
        }

        Ok(out)
    }
}

fn scan_status_str(status: &ScanStatus) -> &'static str {
    match status {
        ScanStatus::Pending => "PENDING",
        ScanStatus::InProgress => "IN_PROGRESS",
        ScanStatus::Completed => "COMPLETED",
        ScanStatus::Failed => "FAILED",
    }
}

fn row_err(err: sqlx::Error) -> StoreError {
    StoreError(err.to_string())
}
