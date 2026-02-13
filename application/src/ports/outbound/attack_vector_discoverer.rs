use async_trait::async_trait;
use serde::{Deserialize, Serialize};

use crate::errors::DiscoveryError;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum AttackVector {
    UrlParam { base_url: String, param: String },
    FormField {
        action_url: String,
        method: String,
        field: String,
        static_fields: Vec<(String, String)>,
    },
}

#[async_trait]
pub trait AttackVectorDiscoverer: Send + Sync {
    async fn discover(&self, target_url: &str) -> Result<Vec<AttackVector>, DiscoveryError>;
}
