use thiserror::Error;

#[derive(Debug, Error)]
#[error("{0}")]
pub struct RepoError(pub String);

#[derive(Debug, Error)]
#[error("{0}")]
pub struct ParseError(pub String);

#[derive(Debug, Error)]
#[error("{0}")]
pub struct StoreError(pub String);

#[derive(Debug, Error)]
#[error("{0}")]
pub struct HttpError(pub String);

#[derive(Debug, Error)]
#[error("{0}")]
pub struct DiscoveryError(pub String);

#[derive(Debug, Error)]
#[error("{0}")]
pub struct ReportError(pub String);

#[derive(Debug, Error)]
#[error("{0}")]
pub struct BrowserError(pub String);

#[derive(Debug, Error)]
pub enum ScanError {
    #[error("repository error: {0}")]
    Repo(#[from] RepoError),
    #[error("parse error: {0}")]
    Parse(#[from] ParseError),
    #[error("store error: {0}")]
    Store(#[from] StoreError),
    #[error("http error: {0}")]
    Http(#[from] HttpError),
    #[error("discovery error: {0}")]
    Discovery(#[from] DiscoveryError),
    #[error("report error: {0}")]
    Report(#[from] ReportError),
    #[error("browser error: {0}")]
    Browser(#[from] BrowserError),
    #[error("dynamic scan error: {0}")]
    Dynamic(String),
}
