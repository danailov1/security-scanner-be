use async_trait::async_trait;
use serde_json::json;

use domain::dynamic::{analyze_response, payloads_for, HttpResponseLite, Payload};
use domain::value_objects::{AttackType, CodeLocation, DetectionMethod, ProjectId, ScanId, Severity};
use domain::entities::Vulnerability;
use domain::fixes::suggestion_for_attack;

use crate::errors::ScanError;
use crate::ports::outbound::{
    AttackVectorDiscoverer, DynamicStore, HttpClient, HttpRequest, VulnerabilityStore,
};
use crate::ports::outbound::attack_vector_discoverer::AttackVector;
use crate::ports::outbound::id_generator::IdGenerator;
use crate::ports::outbound::clock::Clock;
use crate::use_cases::dynamic::DynamicScanUseCase;

pub struct DynamicScanUseCaseImpl<H, D, DS, VS, C, I> {
    http: H,
    discoverer: D,
    dynamic_store: DS,
    vuln_store: VS,
    clock: C,
    ids: I,
    timeout_ms: i64,
}

impl<H, D, DS, VS, C, I> DynamicScanUseCaseImpl<H, D, DS, VS, C, I> {
    pub fn new(
        http: H,
        discoverer: D,
        dynamic_store: DS,
        vuln_store: VS,
        clock: C,
        ids: I,
        timeout_ms: i64,
    ) -> Self {
        Self {
            http,
            discoverer,
            dynamic_store,
            vuln_store,
            clock,
            ids,
            timeout_ms,
        }
    }
}

#[async_trait]
impl<H, D, DS, VS, C, I> DynamicScanUseCase for DynamicScanUseCaseImpl<H, D, DS, VS, C, I>
where
    H: HttpClient,
    D: AttackVectorDiscoverer,
    DS: DynamicStore,
    VS: VulnerabilityStore,
    C: Clock,
    I: IdGenerator,
{
    async fn run_dynamic(
        &self,
        scan_id: ScanId,
        project_id: ProjectId,
        target_url: &str,
    ) -> Result<(), ScanError> {
        let vectors = self.discoverer.discover(target_url).await?;
        let now = self.clock.now();

        for vector in &vectors {
            let vector_json = serde_json::to_string(vector)
                .map_err(|err| ScanError::Dynamic(err.to_string()))?;
            self.dynamic_store
                .insert_attack_vector(scan_id, vector_json, now)
                .await?;
        }

        for vector in vectors {
            let baseline = self.send_baseline(&vector).await?;
            let payloads = self.payloads_for_vector(&vector);

            for payload in payloads {
                let request = build_request_for_payload(&vector, &payload);
                let response = self
                    .http
                    .send(request, self.timeout_ms)
                    .await?;

                let resp_lite = HttpResponseLite {
                    status_code: response.status_code,
                    body: response.body.clone(),
                    elapsed_ms: response.elapsed_ms,
                };

                let analysis = analyze_response(&payload, &resp_lite, baseline);

                let result_json = json!({
                    "vector": &vector,
                    "payload": {
                        "attack_type": payload.attack_type.as_stable_str(),
                        "value": payload.value.as_str(),
                        "description": payload.description.as_str(),
                        "detect": format!("{:?}", payload.detect),
                    },
                    "analysis": {
                        "success": analysis.success,
                        "confidence100": analysis.confidence100,
                        "evidence": analysis.evidence,
                        "status_code": response.status_code,
                        "elapsed_ms": response.elapsed_ms,
                    }
                })
                .to_string();

                let ts = self.clock.now();
                self.dynamic_store
                    .insert_attack_result(scan_id, result_json, ts)
                    .await?;

                if analysis.success {
                    let vid = self.ids.new_vulnerability_id();
                    let location = CodeLocation::new(
                        vector_location(&vector),
                        0,
                        0,
                        analysis.evidence.clone(),
                    );

                    let mut vuln = Vulnerability::new(
                        vid,
                        scan_id,
                        project_id,
                        payload.attack_type,
                        severity_for(payload.attack_type),
                        DetectionMethod::DynamicHttp,
                        location,
                        analysis.evidence,
                        ts,
                    );
                    let suggestion = suggestion_for_attack(payload.attack_type);
                    vuln = vuln.with_fix(
                        suggestion.title,
                        suggestion.description,
                        suggestion.diff,
                    );

                    self.vuln_store.insert_vulnerability(&vuln).await?;
                }
            }
        }

        Ok(())
    }
}

impl<H, D, DS, VS, C, I> DynamicScanUseCaseImpl<H, D, DS, VS, C, I>
where
    H: HttpClient,
    D: AttackVectorDiscoverer,
{
    async fn send_baseline(&self, vector: &AttackVector) -> Result<Option<i64>, ScanError> {
        let request = build_request_for_payload(vector, &baseline_payload(vector));
        let response = self
            .http
            .send(request, self.timeout_ms)
            .await?;
        Ok(Some(response.elapsed_ms))
    }

    fn payloads_for_vector(&self, _vector: &AttackVector) -> Vec<Payload> {
        let mut out = Vec::new();
        out.extend(payloads_for(AttackType::Xss));
        out.extend(payloads_for(AttackType::SqlInjection));
        out
    }
}

fn baseline_payload(vector: &AttackVector) -> Payload {
    match vector {
        AttackVector::UrlParam { .. } => Payload {
            attack_type: AttackType::Xss,
            value: "".into(),
            description: "baseline".into(),
            detect: domain::dynamic::PayloadDetection::Reflection,
        },
        AttackVector::FormField { .. } => Payload {
            attack_type: AttackType::Xss,
            value: "".into(),
            description: "baseline".into(),
            detect: domain::dynamic::PayloadDetection::Reflection,
        },
    }
}

fn build_request_for_payload(vector: &AttackVector, payload: &Payload) -> HttpRequest {
    match vector {
        AttackVector::UrlParam { base_url, param } => {
            let separator = if base_url.contains('?') { "&" } else { "?" };
            let url = format!("{base_url}{separator}{param}={}", payload.value);
            HttpRequest {
                method: "GET".into(),
                url,
                headers: Vec::new(),
                body: None,
            }
        }
        AttackVector::FormField {
            action_url,
            method,
            field,
            static_fields,
        } => {
            let mut parts: Vec<String> = Vec::new();
            parts.push(format!("{}={}", field, payload.value));
            for (k, v) in static_fields {
                parts.push(format!("{}={}", k, v));
            }
            let body = parts.join("&");
            HttpRequest {
                method: method.to_string(),
                url: action_url.to_string(),
                headers: vec![("Content-Type".into(), "application/x-www-form-urlencoded".into())],
                body: Some(body.into_bytes()),
            }
        }
    }
}

fn vector_location(vector: &AttackVector) -> String {
    match vector {
        AttackVector::UrlParam { base_url, .. } => base_url.clone(),
        AttackVector::FormField { action_url, .. } => action_url.clone(),
    }
}

fn severity_for(attack_type: AttackType) -> Severity {
    match attack_type {
        AttackType::SqlInjection => Severity::High,
        AttackType::Xss => Severity::High,
        AttackType::CommandInjection => Severity::High,
        AttackType::PathTraversal => Severity::Medium,
        AttackType::Csrf => Severity::Medium,
    }
}
