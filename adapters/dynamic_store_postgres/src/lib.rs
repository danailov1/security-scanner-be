use async_trait::async_trait;
use sqlx::PgPool;
use uuid::Uuid;

use application::errors::StoreError;
use application::ports::outbound::dynamic_store::DynamicStore;
use domain::value_objects::{ScanId, Timestamp};

#[derive(Clone)]
pub struct DynamicStorePostgres {
    pool: PgPool,
}

impl DynamicStorePostgres {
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
impl DynamicStore for DynamicStorePostgres {
    async fn insert_attack_vector(
        &self,
        scan_id: ScanId,
        vector_json: String,
        created_at: Timestamp,
    ) -> Result<(), StoreError> {
        let scan_uuid = Uuid::from_bytes(*scan_id.as_bytes());
        sqlx::query(
            "INSERT INTO attack_vectors (scan_id, vector_json, created_at) VALUES ($1, $2::jsonb, to_timestamp($3 / 1000.0))",
        )
        .bind(scan_uuid)
        .bind(vector_json)
        .bind(created_at.as_millis())
        .execute(&self.pool)
        .await
        .map_err(|err| StoreError(err.to_string()))?;
        Ok(())
    }

    async fn insert_attack_result(
        &self,
        scan_id: ScanId,
        result_json: String,
        created_at: Timestamp,
    ) -> Result<(), StoreError> {
        let scan_uuid = Uuid::from_bytes(*scan_id.as_bytes());
        sqlx::query(
            "INSERT INTO attack_results (scan_id, result_json, created_at) VALUES ($1, $2::jsonb, to_timestamp($3 / 1000.0))",
        )
        .bind(scan_uuid)
        .bind(result_json)
        .bind(created_at.as_millis())
        .execute(&self.pool)
        .await
        .map_err(|err| StoreError(err.to_string()))?;
        Ok(())
    }
}
