use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;

use application::errors::{RepoError, ScanError, StoreError};
use application::events::ScanEventRecord;
use application::ports::inbound::scan_project::ScanProjectUseCase;
use application::ports::outbound::{
    Clock, EventStore, IdGenerator, VulnerabilityStore,
};
use application::use_cases::scan_project::ScanProjectUseCaseImpl;
use domain::entities::{ScanStatus, Vulnerability};
use domain::rules::{SqlInjectionRule, XssRule};
use domain::services::StaticAnalyzerService;
use domain::value_objects::{
    ProjectId, ScanId, Timestamp, VulnerabilityId,
};

use file_processor_tokio::TokioFileProcessor;
use filesystem::FilesystemRepository;
use parser_treesitter_js::TreeSitterJsParser;

#[derive(Default)]
struct InMemoryStore {
    vulns: Mutex<Vec<Vulnerability>>,
}

#[derive(Clone)]
struct SharedStore(Arc<InMemoryStore>);

impl SharedStore {
    fn new() -> Self {
        Self(Arc::new(InMemoryStore::default()))
    }

    fn count(&self) -> usize {
        self.0.vulns.lock().unwrap().len()
    }
}

#[async_trait]
impl VulnerabilityStore for SharedStore {
    async fn insert_project(
        &self,
        _id: ProjectId,
        _name: &str,
        _root_path: &str,
        _created_at: Timestamp,
    ) -> Result<(), StoreError> {
        Ok(())
    }

    async fn insert_scan(
        &self,
        _id: ScanId,
        _project_id: ProjectId,
        _started_at: Timestamp,
    ) -> Result<(), StoreError> {
        Ok(())
    }

    async fn update_scan_status(
        &self,
        _scan_id: ScanId,
        _status: ScanStatus,
        _completed_at: Option<Timestamp>,
    ) -> Result<(), StoreError> {
        Ok(())
    }

    async fn insert_vulnerability(&self, vuln: &Vulnerability) -> Result<(), StoreError> {
        self.0.vulns.lock().unwrap().push(vuln.clone());
        Ok(())
    }

    async fn list_vulnerabilities_by_scan(
        &self,
        _scan_id: ScanId,
    ) -> Result<Vec<Vulnerability>, StoreError> {
        Ok(self.0.vulns.lock().unwrap().clone())
    }
}

#[derive(Default)]
struct InMemoryEventStore {
    events: Mutex<Vec<ScanEventRecord>>,
}

#[derive(Clone)]
struct SharedEventStore(Arc<InMemoryEventStore>);

impl SharedEventStore {
    fn new() -> Self {
        Self(Arc::new(InMemoryEventStore::default()))
    }
}

#[async_trait]
impl EventStore for SharedEventStore {
    async fn record(&self, event: ScanEventRecord) -> Result<(), StoreError> {
        self.0.events.lock().unwrap().push(event);
        Ok(())
    }

    async fn list_by_scan(&self, _scan_id: ScanId) -> Result<Vec<ScanEventRecord>, StoreError> {
        Ok(self.0.events.lock().unwrap().clone())
    }
}

struct FixedClock;

impl Clock for FixedClock {
    fn now(&self) -> Timestamp {
        Timestamp::from_millis(1_700_000_000_000)
    }
}

#[derive(Default)]
struct FixedIds {
    counter: Mutex<u8>,
}

impl FixedIds {
    fn next(&self) -> [u8; 16] {
        let mut counter = self.counter.lock().unwrap();
        let val = *counter;
        *counter = counter.wrapping_add(1);
        let mut bytes = [0u8; 16];
        bytes[0] = val;
        bytes
    }
}

impl IdGenerator for FixedIds {
    fn new_scan_id(&self) -> ScanId {
        ScanId::from_bytes(self.next())
    }

    fn new_project_id(&self) -> ProjectId {
        ProjectId::from_bytes(self.next())
    }

    fn new_vulnerability_id(&self) -> VulnerabilityId {
        VulnerabilityId::from_bytes(self.next())
    }
}

#[tokio::test]
async fn fixture_scan_detects_vulnerabilities() -> Result<(), ScanError> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../tests/fixtures/vulnerable-app");

    let repo = FilesystemRepository::new();
    let parser = TreeSitterJsParser::new();
    let store = SharedStore::new();
    let events = SharedEventStore::new();
    let clock = FixedClock;
    let ids = FixedIds::default();

    let analyzer = StaticAnalyzerService::new(vec![
        Box::new(SqlInjectionRule),
        Box::new(XssRule),
    ]);

    let use_case = ScanProjectUseCaseImpl::<_, _, _, _, _, _, TokioFileProcessor, application::use_cases::dynamic::NoDynamic>::new(
        repo,
        parser,
        store.clone(),
        events,
        clock,
        ids,
        analyzer,
        TokioFileProcessor::new(4),
    );

    let _scan_id = use_case
        .scan_project(&root, Some("fixture".into()), None)
        .await?;

    assert!(store.count() > 0);

    Ok(())
}

#[allow(dead_code)]
fn fixture_root() -> Result<PathBuf, RepoError> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../tests/fixtures/vulnerable-app");
    Ok(root)
}
