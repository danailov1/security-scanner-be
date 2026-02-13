use async_trait::async_trait;
use std::path::Path;

use domain::entities::{ScanStatus, Vulnerability};
use domain::rules::types::ScanContext;
use domain::services::StaticAnalyzerService;
use domain::value_objects::{DetectionMethod, ScanId};
use domain::fixes::suggestion_for_attack;

use crate::errors::ScanError;
use crate::events::ScanEventRecord;
use crate::ports::inbound::scan_project::ScanProjectUseCase;
use crate::ports::outbound::{
    Clock, CodeParser, CodebaseRepository, EventStore, FileProcessor, IdGenerator,
    VulnerabilityStore,
};
use crate::use_cases::file_processor::InlineFileProcessor;

pub struct ScanProjectUseCaseImpl<
    R,
    P,
    VS,
    ES,
    C,
    I,
    FP = InlineFileProcessor,
    DYN = crate::use_cases::dynamic::NoDynamic,
> {
    repo: R,
    parser: P,
    store: VS,
    events: ES,
    clock: C,
    ids: I,
    static_analyzer: StaticAnalyzerService,
    file_processor: FP,
    dynamic: Option<DYN>,
}

impl<R, P, VS, ES, C, I, FP, DYN> ScanProjectUseCaseImpl<R, P, VS, ES, C, I, FP, DYN> {
    pub fn new(
        repo: R,
        parser: P,
        store: VS,
        events: ES,
        clock: C,
        ids: I,
        static_analyzer: StaticAnalyzerService,
        file_processor: FP,
    ) -> Self {
        Self {
            repo,
            parser,
            store,
            events,
            clock,
            ids,
            static_analyzer,
            file_processor,
            dynamic: None,
        }
    }

    pub fn with_dynamic(mut self, dyn_engine: DYN) -> Self {
        self.dynamic = Some(dyn_engine);
        self
    }
}

#[async_trait]
impl<R, P, VS, ES, C, I, FP, DYN> ScanProjectUseCase
    for ScanProjectUseCaseImpl<R, P, VS, ES, C, I, FP, DYN>
where
    R: CodebaseRepository,
    P: CodeParser,
    VS: VulnerabilityStore,
    ES: EventStore,
    C: Clock,
    I: IdGenerator,
    FP: FileProcessor,
    DYN: crate::use_cases::dynamic::DynamicScanUseCase + Send + Sync,
{
    async fn scan_project(
        &self,
        project_path: &Path,
        project_name: Option<String>,
        target_url: Option<String>,
    ) -> Result<ScanId, ScanError> {
        let project_id = self.ids.new_project_id();
        let scan_id = self.ids.new_scan_id();
        let now = self.clock.now();

        self.store
            .insert_project(
                project_id,
                project_name.as_deref().unwrap_or("unnamed"),
                project_path.to_string_lossy().as_ref(),
                now,
            )
            .await?;
        self.store.insert_scan(scan_id, project_id, now).await?;

        self.events
            .record(ScanEventRecord {
                scan_id: scan_id.into(),
                timestamp_ms: now.as_millis(),
                event_type: "SCAN_STARTED".into(),
                payload_json: "{}".into(),
            })
            .await?;

        let files = self.repo.list_js_files(project_path).await?;
        let ctx = ScanContext {
            scan_id,
            project_id,
            ruleset_version: "RULESET_1",
        };
        let descs_by_file = self
            .file_processor
            .process_files(files, |file| async move {
                let src = self.repo.read_file(&file).await?;
                let ast = self.parser.parse_js(&src, &file).await?;
                Ok(self.static_analyzer.analyze_file(&ast, &ctx))
            })
            .await?;

        for descs in descs_by_file {
            for d in descs {
                let vid = self.ids.new_vulnerability_id();
                let ts = self.clock.now();
                let mut vuln = Vulnerability::new(
                    vid,
                    scan_id,
                    project_id,
                    d.attack_type,
                    d.severity,
                    DetectionMethod::Static,
                    d.location,
                    d.evidence,
                    ts,
                );
                let suggestion = suggestion_for_attack(d.attack_type);
                vuln = vuln.with_fix(
                    suggestion.title,
                    suggestion.description,
                    suggestion.diff,
                );
                self.store.insert_vulnerability(&vuln).await?;
            }
        }

        if let (Some(url), Some(dyn_engine)) = (target_url.as_deref(), self.dynamic.as_ref()) {
            dyn_engine.run_dynamic(scan_id, project_id, url).await?;
        }

        let done = self.clock.now();
        self.store
            .update_scan_status(scan_id, ScanStatus::Completed, Some(done))
            .await?;
        self.events
            .record(ScanEventRecord {
                scan_id: scan_id.into(),
                timestamp_ms: done.as_millis(),
                event_type: "SCAN_COMPLETED".into(),
                payload_json: "{}".into(),
            })
            .await?;

        Ok(scan_id)
    }
}
