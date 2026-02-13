use async_trait::async_trait;

use domain::dynamic::payloads_for;
use domain::entities::Vulnerability;
use domain::fixes::suggestion_for_attack;
use domain::value_objects::{
    AttackType, CodeLocation, DetectionMethod, ProjectId, ScanId, Severity,
};

use crate::errors::ScanError;
use crate::ports::outbound::{
    Clock, DomScanInput, DomScanResult, HeadlessBrowser, IdGenerator, VulnerabilityStore,
};

#[async_trait]
pub trait DomDynamicUseCase: Send + Sync {
    async fn run_dom_dynamic(
        &self,
        scan_id: ScanId,
        project_id: ProjectId,
        target_url: &str,
    ) -> Result<(), ScanError>;
}

pub struct DomDynamicUseCaseImpl<HB, VS, C, I> {
    browser: HB,
    store: VS,
    clock: C,
    ids: I,
    timeout_ms: i64,
}

impl<HB, VS, C, I> DomDynamicUseCaseImpl<HB, VS, C, I> {
    pub fn new(browser: HB, store: VS, clock: C, ids: I, timeout_ms: i64) -> Self {
        Self {
            browser,
            store,
            clock,
            ids,
            timeout_ms,
        }
    }
}

#[async_trait]
impl<HB, VS, C, I> DomDynamicUseCase for DomDynamicUseCaseImpl<HB, VS, C, I>
where
    HB: HeadlessBrowser,
    VS: VulnerabilityStore,
    C: Clock,
    I: IdGenerator,
{
    async fn run_dom_dynamic(
        &self,
        scan_id: ScanId,
        project_id: ProjectId,
        target_url: &str,
    ) -> Result<(), ScanError> {
        let payloads: Vec<String> = payloads_for(AttackType::Xss)
            .into_iter()
            .map(|p| p.value)
            .collect();

        let input = DomScanInput {
            url: target_url.to_string(),
            payloads,
        };

        let results = self.browser.run_dom_scan(input, self.timeout_ms).await?;

        for DomScanResult { payload, success, evidence } in results {
            if !success {
                continue;
            }
            let vid = self.ids.new_vulnerability_id();
            let ts = self.clock.now();
            let location = CodeLocation::new(
                target_url.to_string(),
                0,
                0,
                format!("DOM XSS payload triggered: {payload}"),
            );

            let mut vuln = Vulnerability::new(
                vid,
                scan_id,
                project_id,
                AttackType::Xss,
                Severity::High,
                DetectionMethod::DynamicDom,
                location,
                evidence,
                ts,
            );
            let fix = suggestion_for_attack(AttackType::Xss);
            vuln = vuln.with_fix(fix.title, fix.description, fix.diff);

            self.store.insert_vulnerability(&vuln).await?;
        }

        Ok(())
    }
}
