use crate::value_objects::{ProjectId, ScanId, Timestamp};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScanStatus {
    Pending,
    InProgress,
    Completed,
    Failed,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Scan {
    id: ScanId,
    project_id: ProjectId,
    status: ScanStatus,
    started_at: Timestamp,
    completed_at: Option<Timestamp>,
}

impl Scan {
    pub fn new(id: ScanId, project_id: ProjectId, started_at: Timestamp) -> Self {
        Self {
            id,
            project_id,
            status: ScanStatus::InProgress,
            started_at,
            completed_at: None,
        }
    }

    pub fn id(&self) -> ScanId {
        self.id
    }

    pub fn project_id(&self) -> ProjectId {
        self.project_id
    }

    pub fn status(&self) -> &ScanStatus {
        &self.status
    }

    pub fn started_at(&self) -> Timestamp {
        self.started_at
    }

    pub fn completed_at(&self) -> Option<Timestamp> {
        self.completed_at
    }

    pub fn complete(mut self, ts: Timestamp) -> Self {
        self.status = ScanStatus::Completed;
        self.completed_at = Some(ts);
        self
    }

    pub fn fail(mut self, ts: Timestamp) -> Self {
        self.status = ScanStatus::Failed;
        self.completed_at = Some(ts);
        self
    }
}
