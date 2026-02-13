use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;

use application::errors::{RepoError, StoreError, ScanError, ParseError};
use application::events::ScanEventRecord;
use application::ports::inbound::scan_project::ScanProjectUseCase;
use application::ports::outbound::{
    Clock, CodeParser, CodebaseRepository, EventStore, IdGenerator, VulnerabilityStore,
};
use application::use_cases::scan_project::ScanProjectUseCaseImpl;
use application::use_cases::file_processor::InlineFileProcessor;
use domain::ast::AstNode;
use domain::rules::{SqlInjectionRule, XssRule};
use domain::services::StaticAnalyzerService;
use domain::value_objects::{
    AttackType, DetectionMethod, ProjectId, ScanId, Severity, SourceLocation, Timestamp,
    VulnerabilityId,
};
use domain::entities::{ScanStatus, Vulnerability};

fn loc() -> SourceLocation {
    SourceLocation {
        file_path: "test.js".into(),
        start_line: 1,
        start_column: 1,
        end_line: 1,
        end_column: 1,
    }
}

fn ident(name: &str) -> AstNode {
    AstNode::Identifier {
        name: name.into(),
        location: loc(),
    }
}

fn member(object: AstNode, property: &str) -> AstNode {
    AstNode::MemberExpr {
        object: Box::new(object),
        property: property.into(),
        computed: false,
        location: loc(),
    }
}

fn call(callee: AstNode, arguments: Vec<AstNode>) -> AstNode {
    AstNode::CallExpr {
        callee: Box::new(callee),
        arguments,
        location: loc(),
    }
}

struct InMemoryRepo {
    files: Vec<PathBuf>,
    contents: String,
}

#[async_trait]
impl CodebaseRepository for InMemoryRepo {
    async fn list_js_files(&self, _root: &Path) -> Result<Vec<PathBuf>, RepoError> {
        Ok(self.files.clone())
    }

    async fn read_file(&self, _path: &Path) -> Result<String, RepoError> {
        Ok(self.contents.clone())
    }

    async fn read_file_lines(
        &self,
        _path: &Path,
        start: u32,
        end: u32,
    ) -> Result<Vec<String>, RepoError> {
        if start == 0 || end < start {
            return Ok(Vec::new());
        }
        Ok(self
            .contents
            .lines()
            .skip((start - 1) as usize)
            .take((end - start + 1) as usize)
            .map(|s| s.to_string())
            .collect())
    }
}

struct StubParser {
    ast: AstNode,
}

#[async_trait]
impl CodeParser for StubParser {
    async fn parse_js(&self, _source: &str, _file_path: &Path) -> Result<AstNode, ParseError> {
        Ok(self.ast.clone())
    }
}

#[derive(Default)]
struct InMemoryStore {
    projects: Mutex<Vec<ProjectId>>,
    scans: Mutex<Vec<ScanId>>,
    status_updates: Mutex<Vec<ScanStatus>>,
    vulns: Mutex<Vec<Vulnerability>>,
}

#[derive(Clone)]
struct SharedStore(Arc<InMemoryStore>);

impl SharedStore {
    fn new() -> Self {
        Self(Arc::new(InMemoryStore::default()))
    }
}

#[async_trait]
impl VulnerabilityStore for SharedStore {
    async fn insert_project(
        &self,
        id: ProjectId,
        _name: &str,
        _root_path: &str,
        _created_at: Timestamp,
    ) -> Result<(), StoreError> {
        self.0.projects.lock().unwrap().push(id);
        Ok(())
    }

    async fn insert_scan(
        &self,
        id: ScanId,
        _project_id: ProjectId,
        _started_at: Timestamp,
    ) -> Result<(), StoreError> {
        self.0.scans.lock().unwrap().push(id);
        Ok(())
    }

    async fn update_scan_status(
        &self,
        _scan_id: ScanId,
        status: ScanStatus,
        _completed_at: Option<Timestamp>,
    ) -> Result<(), StoreError> {
        self.0.status_updates.lock().unwrap().push(status);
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
        Timestamp::from_millis(1234)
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
async fn scan_project_creates_vulnerability_and_events() -> Result<(), ScanError> {
    let repo = InMemoryRepo {
        files: vec![PathBuf::from("test.js")],
        contents: "dummy".into(),
    };

    let ast = AstNode::Program {
        body: vec![AstNode::FunctionDecl {
            name: Some("handler".into()),
            params: vec![],
            body: vec![call(
                member(ident("res"), "send"),
                vec![member(member(ident("req"), "query"), "id")],
            )],
            location: loc(),
        }],
    };

    let parser = StubParser { ast };
    let store = SharedStore::new();
    let events = SharedEventStore::new();
    let clock = FixedClock;
    let ids = FixedIds::default();

    let analyzer = StaticAnalyzerService::new(vec![
        Box::new(SqlInjectionRule),
        Box::new(XssRule),
    ]);

    let use_case = ScanProjectUseCaseImpl::<_, _, _, _, _, _, InlineFileProcessor, application::use_cases::dynamic::NoDynamic>::new(
        repo,
        parser,
        store.clone(),
        events.clone(),
        clock,
        ids,
        analyzer,
        InlineFileProcessor::new(),
    );

    let scan_id = use_case
        .scan_project(Path::new("/tmp"), None, None)
        .await?;

    let vulns = store.list_vulnerabilities_by_scan(scan_id).await?;
    assert_eq!(vulns.len(), 1);
    assert_eq!(vulns[0].attack_type(), AttackType::Xss);
    assert_eq!(vulns[0].severity(), Severity::High);
    assert_eq!(vulns[0].detection_method(), DetectionMethod::Static);

    let events_list = events.list_by_scan(scan_id).await?;
    assert_eq!(events_list.len(), 2);

    Ok(())
}
