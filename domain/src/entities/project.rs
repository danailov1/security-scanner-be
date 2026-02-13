extern crate alloc;

use alloc::string::String;

use crate::value_objects::{ProjectId, Timestamp};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Project {
    id: ProjectId,
    name: String,
    root_path: String,
    created_at: Timestamp,
}

impl Project {
    pub fn new(id: ProjectId, name: String, root_path: String, created_at: Timestamp) -> Self {
        Self {
            id,
            name,
            root_path,
            created_at,
        }
    }

    pub fn id(&self) -> ProjectId {
        self.id
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn root_path(&self) -> &str {
        &self.root_path
    }

    pub fn created_at(&self) -> Timestamp {
        self.created_at
    }
}
