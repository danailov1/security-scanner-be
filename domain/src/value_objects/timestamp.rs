#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Timestamp {
    millis: i64,
}

impl Timestamp {
    pub const fn from_millis(m: i64) -> Self {
        Self { millis: m }
    }

    pub const fn as_millis(&self) -> i64 {
        self.millis
    }
}
