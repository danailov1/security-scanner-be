use async_trait::async_trait;

use domain::value_objects::ScanId;

use crate::{errors::StoreError, events::ScanEventRecord};

#[async_trait]
pub trait EventStore: Send + Sync {
    async fn record(&self, event: ScanEventRecord) -> Result<(), StoreError>;
    async fn list_by_scan(&self, scan_id: ScanId) -> Result<Vec<ScanEventRecord>, StoreError>;
}
