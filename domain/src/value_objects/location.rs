extern crate alloc;

use alloc::string::String;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CodeLocation {
    pub file_path: String,
    pub line: u32,
    pub column: u32,
    pub snippet: String,
}

impl CodeLocation {
    pub fn new(file_path: String, line: u32, column: u32, snippet: String) -> Self {
        Self {
            file_path,
            line,
            column,
            snippet,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SourceLocation {
    pub file_path: String,
    pub start_line: u32,
    pub start_column: u32,
    pub end_line: u32,
    pub end_column: u32,
}
