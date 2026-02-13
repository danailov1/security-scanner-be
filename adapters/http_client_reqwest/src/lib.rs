use async_trait::async_trait;
use std::time::Instant;

use application::errors::HttpError;
use application::ports::outbound::http_client::{HttpClient, HttpRequest, HttpResponse};

pub struct ReqwestHttpClient {
    client: reqwest::Client,
}

impl ReqwestHttpClient {
    pub fn new() -> Self {
        Self {
            client: reqwest::Client::new(),
        }
    }
}

#[async_trait]
impl HttpClient for ReqwestHttpClient {
    async fn send(&self, req: HttpRequest, timeout_ms: i64) -> Result<HttpResponse, HttpError> {
        let method = req
            .method
            .parse::<reqwest::Method>()
            .map_err(|err| HttpError(err.to_string()))?;

        let mut builder = self.client.request(method, &req.url);
        for (key, value) in req.headers {
            builder = builder.header(key, value);
        }
        if let Some(body) = req.body {
            builder = builder.body(body);
        }
        if timeout_ms > 0 {
            builder = builder.timeout(std::time::Duration::from_millis(timeout_ms as u64));
        }

        let start = Instant::now();
        let response = builder
            .send()
            .await
            .map_err(|err| HttpError(err.to_string()))?;
        let status_code = response.status().as_u16();
        let headers = response
            .headers()
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_str().unwrap_or("").to_string()))
            .collect();
        let body_bytes = response
            .bytes()
            .await
            .map_err(|err| HttpError(err.to_string()))?;
        let body = String::from_utf8_lossy(&body_bytes).to_string();
        let elapsed_ms = start.elapsed().as_millis() as i64;

        Ok(HttpResponse {
            status_code,
            headers,
            body,
            elapsed_ms,
        })
    }
}
