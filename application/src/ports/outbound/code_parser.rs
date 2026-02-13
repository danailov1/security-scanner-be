use async_trait::async_trait;
use std::path::Path;

use domain::ast::AstNode;

use crate::errors::ParseError;

#[async_trait]
pub trait CodeParser: Send + Sync {
    async fn parse_js(&self, source: &str, file_path: &Path) -> Result<AstNode, ParseError>;
}
