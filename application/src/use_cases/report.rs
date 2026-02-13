use async_trait::async_trait;

use domain::value_objects::ScanId;

use crate::errors::ScanError;
use crate::ports::inbound::report::ReportUseCase;
use crate::ports::outbound::{Clock, ReportGenerator, VulnerabilityStore};
use crate::reports::{ReportOutput, ScanReport};

pub struct ReportUseCaseImpl<VS, C, RG> {
    store: VS,
    clock: C,
    report_gen: RG,
}

impl<VS, C, RG> ReportUseCaseImpl<VS, C, RG> {
    pub fn new(store: VS, clock: C, report_gen: RG) -> Self {
        Self {
            store,
            clock,
            report_gen,
        }
    }
}

#[async_trait]
impl<VS, C, RG> ReportUseCase for ReportUseCaseImpl<VS, C, RG>
where
    VS: VulnerabilityStore,
    C: Clock,
    RG: ReportGenerator,
{
    async fn generate_report(&self, scan_id: ScanId) -> Result<ReportOutput, ScanError> {
        let vulns = self.store.list_vulnerabilities_by_scan(scan_id).await?;
        let project_id = vulns.first().map(|v| v.project_id());
        let report = ScanReport::new(scan_id, project_id, self.clock.now(), vulns);
        let html = self.report_gen.generate_html(&report).await?;
        let json = self.report_gen.generate_json(&report).await?;

        Ok(ReportOutput { html, json })
    }
}
