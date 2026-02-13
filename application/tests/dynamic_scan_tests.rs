use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use wiremock::matchers::method;
use wiremock::{Mock, MockServer, Request, Respond, ResponseTemplate};

use application::errors::{DiscoveryError, ScanError, StoreError};
use application::ports::outbound::attack_vector_discoverer::AttackVector;
use application::ports::outbound::dynamic_store::DynamicStore;
use application::ports::outbound::{
    AttackVectorDiscoverer, Clock, IdGenerator, VulnerabilityStore,
};
use application::use_cases::dynamic::DynamicScanUseCaseImpl;
use domain::entities::{ScanStatus, Vulnerability};
use domain::value_objects::{ProjectId, ScanId, Timestamp, VulnerabilityId};

use http_client_reqwest::ReqwestHttpClient;

struct EchoBodyResponder;

impl Respond for EchoBodyResponder {
    fn respond(&self, req: &Request) -> ResponseTemplate {
        let body = String::from_utf8_lossy(&req.body);
        let resp = format!("echo:{body} SQL syntax");
        ResponseTemplate::new(200).set_body_string(resp)
    }
}

#[derive(Clone)]
struct StubDiscoverer {
    vectors: Vec<AttackVector>,
}

#[async_trait]
impl AttackVectorDiscoverer for StubDiscoverer {
    async fn discover(&self, _target_url: &str) -> Result<Vec<AttackVector>, DiscoveryError> {
        Ok(self.vectors.clone())
    }
}

#[derive(Default)]
struct InMemoryDynamicStore {
    vectors: Mutex<Vec<String>>,
    results: Mutex<Vec<String>>,
}

#[derive(Clone)]
struct SharedDynamicStore(Arc<InMemoryDynamicStore>);

impl SharedDynamicStore {
    fn new() -> Self {
        Self(Arc::new(InMemoryDynamicStore::default()))
    }

    fn vector_count(&self) -> usize {
        self.0.vectors.lock().unwrap().len()
    }

    fn result_count(&self) -> usize {
        self.0.results.lock().unwrap().len()
    }
}

#[async_trait]
impl DynamicStore for SharedDynamicStore {
    async fn insert_attack_vector(
        &self,
        _scan_id: ScanId,
        vector_json: String,
        _created_at: Timestamp,
    ) -> Result<(), StoreError> {
        self.0.vectors.lock().unwrap().push(vector_json);
        Ok(())
    }

    async fn insert_attack_result(
        &self,
        _scan_id: ScanId,
        result_json: String,
        _created_at: Timestamp,
    ) -> Result<(), StoreError> {
        self.0.results.lock().unwrap().push(result_json);
        Ok(())
    }
}

#[derive(Default)]
struct InMemoryVulnStore {
    vulns: Mutex<Vec<Vulnerability>>,
}

#[derive(Clone)]
struct SharedVulnStore(Arc<InMemoryVulnStore>);

impl SharedVulnStore {
    fn new() -> Self {
        Self(Arc::new(InMemoryVulnStore::default()))
    }

    fn count(&self) -> usize {
        self.0.vulns.lock().unwrap().len()
    }
}

#[async_trait]
impl VulnerabilityStore for SharedVulnStore {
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
async fn dynamic_scan_detects_reflection_and_sql_error() -> Result<(), ScanError> {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(EchoBodyResponder)
        .mount(&server)
        .await;

    let vectors = vec![AttackVector::FormField {
        action_url: format!("{}/submit", server.uri()),
        method: "POST".into(),
        field: "q".into(),
        static_fields: Vec::new(),
    }];

    let discoverer = StubDiscoverer { vectors };
    let dynamic_store = SharedDynamicStore::new();
    let vuln_store = SharedVulnStore::new();
    let clock = FixedClock;
    let ids = FixedIds::default();
    let http = ReqwestHttpClient::new();

    let use_case = DynamicScanUseCaseImpl::new(
        http,
        discoverer,
        dynamic_store.clone(),
        vuln_store.clone(),
        clock,
        ids,
        5_000,
    );

    use_case
        .run_dynamic(
            ScanId::from_bytes([1; 16]),
            ProjectId::from_bytes([2; 16]),
            &server.uri(),
        )
        .await?;

    assert_eq!(dynamic_store.vector_count(), 1);
    assert_eq!(dynamic_store.result_count(), 4);
    assert_eq!(vuln_store.count(), 4);

    Ok(())
}
