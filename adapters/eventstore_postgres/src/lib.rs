use async_trait::async_trait;
use sqlx::{PgPool, Row};
use uuid::Uuid;

use application::errors::StoreError;
use application::events::{ScanEventRecord, ScanIdBytes};
use application::ports::outbound::event_store::EventStore;
use domain::value_objects::ScanId;

#[derive(Clone)]
pub struct EventStorePostgres {
    pool: PgPool,
}

impl EventStorePostgres {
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
impl EventStore for EventStorePostgres {
    async fn record(&self, event: ScanEventRecord) -> Result<(), StoreError> {
        let scan_id = Uuid::from_bytes(event.scan_id.0);
        sqlx::query(
            "INSERT INTO scan_events (scan_id, timestamp_ms, event_type, payload_json) VALUES ($1, $2, $3, $4::jsonb)",
        )
        .bind(scan_id)
        .bind(event.timestamp_ms)
        .bind(event.event_type)
        .bind(event.payload_json)
        .execute(&self.pool)
        .await
        .map_err(|err| StoreError(err.to_string()))?;

        Ok(())
    }

    async fn list_by_scan(&self, scan_id: ScanId) -> Result<Vec<ScanEventRecord>, StoreError> {
        let scan_uuid = Uuid::from_bytes(*scan_id.as_bytes());

        let rows = sqlx::query(
            "SELECT scan_id, timestamp_ms, event_type, payload_json::text AS payload_json
             FROM scan_events
             WHERE scan_id = $1
             ORDER BY timestamp_ms ASC",
        )
        .bind(scan_uuid)
        .fetch_all(&self.pool)
        .await
        .map_err(|err| StoreError(err.to_string()))?;

        let mut out = Vec::new();
        for row in rows {
            let scan_id: Uuid = row.try_get("scan_id").map_err(row_err)?;
            let timestamp_ms: i64 = row.try_get("timestamp_ms").map_err(row_err)?;
            let event_type: String = row.try_get("event_type").map_err(row_err)?;
            let payload_json: String = row.try_get("payload_json").map_err(row_err)?;

            out.push(ScanEventRecord {
                scan_id: ScanIdBytes(*scan_id.as_bytes()),
                timestamp_ms,
                event_type,
                payload_json,
            });
        }

        Ok(out)
    }
}

fn row_err(err: sqlx::Error) -> StoreError {
    StoreError(err.to_string())
}
