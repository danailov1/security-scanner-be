use async_trait::async_trait;
use scraper::{Html, Selector};

use application::errors::DiscoveryError;
use application::ports::outbound::attack_vector_discoverer::{AttackVector, AttackVectorDiscoverer};

pub struct SimpleAttackVectorDiscoverer {
    client: reqwest::Client,
}

impl SimpleAttackVectorDiscoverer {
    pub fn new() -> Self {
        Self {
            client: reqwest::Client::new(),
        }
    }
}

#[async_trait]
impl AttackVectorDiscoverer for SimpleAttackVectorDiscoverer {
    async fn discover(&self, target_url: &str) -> Result<Vec<AttackVector>, DiscoveryError> {
        let mut out = Vec::new();

        if let Some(idx) = target_url.find('?') {
            let base_url = target_url[..idx].to_string();
            let query = &target_url[idx + 1..];
            for part in query.split('&') {
                if part.is_empty() {
                    continue;
                }
                let param = part.split('=').next().unwrap_or("");
                if !param.is_empty() {
                    out.push(AttackVector::UrlParam {
                        base_url: base_url.clone(),
                        param: param.to_string(),
                    });
                }
            }
        }

        let response = self
            .client
            .get(target_url)
            .send()
            .await
            .map_err(|err| DiscoveryError(err.to_string()))?;
        let body = response
            .text()
            .await
            .map_err(|err| DiscoveryError(err.to_string()))?;

        let doc = Html::parse_document(&body);
        let form_sel = Selector::parse("form").map_err(|err| DiscoveryError(err.to_string()))?;
        let input_sel = Selector::parse("input").map_err(|err| DiscoveryError(err.to_string()))?;

        for form in doc.select(&form_sel) {
            let action = form.value().attr("action").unwrap_or(target_url).to_string();
            let method = form
                .value()
                .attr("method")
                .unwrap_or("GET")
                .to_uppercase();

            let mut inputs = Vec::new();
            for input in form.select(&input_sel) {
                let Some(name) = input.value().attr("name") else { continue };
                let value = input.value().attr("value").unwrap_or("").to_string();
                inputs.push((name.to_string(), value));
            }

            for (idx, (field_name, _)) in inputs.iter().enumerate() {
                let mut static_fields = Vec::new();
                for (j, (other_name, other_value)) in inputs.iter().enumerate() {
                    if j != idx {
                        static_fields.push((other_name.clone(), other_value.clone()));
                    }
                }

                out.push(AttackVector::FormField {
                    action_url: action.clone(),
                    method: method.clone(),
                    field: field_name.clone(),
                    static_fields,
                });
            }
        }

        Ok(out)
    }
}
