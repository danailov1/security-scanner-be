use async_trait::async_trait;
use percent_encoding::{utf8_percent_encode, NON_ALPHANUMERIC};
use tokio::time::Duration;

use application::errors::BrowserError;
use application::ports::outbound::{DomScanInput, DomScanResult, HeadlessBrowser};

use headless_chrome::{Browser, LaunchOptionsBuilder};

pub struct HeadlessBrowserCdp;

impl HeadlessBrowserCdp {
    pub fn new() -> Self {
        Self
    }
}

#[async_trait]
impl HeadlessBrowser for HeadlessBrowserCdp {
    async fn run_dom_scan(
        &self,
        input: DomScanInput,
        timeout_ms: i64,
    ) -> Result<Vec<DomScanResult>, BrowserError> {
        let timeout = Duration::from_millis(timeout_ms.max(1) as u64);
        let handle = tokio::task::spawn_blocking(move || run_blocking(input));
        match tokio::time::timeout(timeout, handle).await {
            Ok(Ok(res)) => res,
            Ok(Err(err)) => Err(BrowserError(format!("headless browser task failed: {err}"))),
            Err(_) => Err(BrowserError("headless browser timeout".into())),
        }
    }
}

fn run_blocking(input: DomScanInput) -> Result<Vec<DomScanResult>, BrowserError> {
    let options = LaunchOptionsBuilder::default()
        .headless(true)
        .build()
        .map_err(err)?;
    let browser = Browser::new(options).map_err(err)?;
    let tab = browser.new_tab().map_err(err)?;

    let mut results = Vec::new();
    for payload in input.payloads {
        let encoded = utf8_percent_encode(&payload, NON_ALPHANUMERIC).to_string();
        let url = format!("{}#{}", input.url, encoded);

        tab.navigate_to(&url).map_err(err)?;
        tab.wait_until_navigated().map_err(err)?;

        let quoted = serde_json::to_string(&payload).map_err(err)?;
        let js = format!(
            "document.documentElement && document.documentElement.innerHTML.includes({quoted})"
        );
        let eval = tab.evaluate(&js, false).map_err(err)?;
        let hit = eval.value.and_then(|v| v.as_bool()).unwrap_or(false);
        let evidence = if hit {
            "payload reflected in DOM".to_string()
        } else {
            "payload not found in DOM".to_string()
        };

        results.push(DomScanResult {
            payload,
            success: hit,
            evidence,
        });
    }

    Ok(results)
}

fn err<E: std::fmt::Display>(err: E) -> BrowserError {
    BrowserError(err.to_string())
}
