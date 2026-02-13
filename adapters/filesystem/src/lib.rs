use async_trait::async_trait;
use std::path::{Path, PathBuf};

use application::errors::RepoError;
use application::ports::outbound::codebase_repository::CodebaseRepository;

pub struct FilesystemRepository;

impl FilesystemRepository {
    pub fn new() -> Self {
        Self
    }
}

#[async_trait]
impl CodebaseRepository for FilesystemRepository {
    async fn list_js_files(&self, root: &Path) -> Result<Vec<PathBuf>, RepoError> {
        let mut out = Vec::new();
        let mut stack = vec![root.to_path_buf()];

        while let Some(dir) = stack.pop() {
            let mut entries = tokio::fs::read_dir(&dir)
                .await
                .map_err(|err| RepoError(err.to_string()))?;

            while let Some(entry) = entries
                .next_entry()
                .await
                .map_err(|err| RepoError(err.to_string()))?
            {
                let path = entry.path();
                let file_type = entry
                    .file_type()
                    .await
                    .map_err(|err| RepoError(err.to_string()))?;

                if file_type.is_dir() {
                    stack.push(path);
                } else if file_type.is_file() {
                    if path.extension().and_then(|e| e.to_str()) == Some("js") {
                        out.push(path);
                    }
                }
            }
        }

        Ok(out)
    }

    async fn read_file(&self, path: &Path) -> Result<String, RepoError> {
        tokio::fs::read_to_string(path)
            .await
            .map_err(|err| RepoError(err.to_string()))
    }

    async fn read_file_lines(
        &self,
        path: &Path,
        start: u32,
        end: u32,
    ) -> Result<Vec<String>, RepoError> {
        if start == 0 || end == 0 || end < start {
            return Ok(Vec::new());
        }

        let content = self.read_file(path).await?;
        let lines: Vec<&str> = content.lines().collect();
        let start_idx = (start - 1) as usize;
        let end_idx = (end - 1) as usize;

        if start_idx >= lines.len() {
            return Ok(Vec::new());
        }

        let end_idx = end_idx.min(lines.len().saturating_sub(1));
        Ok(lines[start_idx..=end_idx]
            .iter()
            .map(|line| line.to_string())
            .collect())
    }
}
