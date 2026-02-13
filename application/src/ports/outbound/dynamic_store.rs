use async_trait::async_trait;

use domain::value_objects::{ScanId, Timestamp};

use crate::errors::StoreError;

#[async_trait]
pub trait DynamicStore: Send + Sync {
    async fn insert_attack_vector(
        &self,
        scan_id: ScanId,
        vector_json: String,
        created_at: Timestamp,
    ) -> Result<(), StoreError>;
    async fn insert_attack_result(
        &self,
        scan_id: ScanId,
        result_json: String,
        created_at: Timestamp,
    ) -> Result<(), StoreError>;
}
