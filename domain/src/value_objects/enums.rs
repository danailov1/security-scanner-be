#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Severity {
    Critical,
    High,
    Medium,
    Low,
    Info,
}

impl Severity {
    pub fn as_stable_str(&self) -> &'static str {
        match self {
            Self::Critical => "CRITICAL",
            Self::High => "HIGH",
            Self::Medium => "MEDIUM",
            Self::Low => "LOW",
            Self::Info => "INFO",
        }
    }

    pub fn from_stable_str(s: &str) -> Option<Self> {
        match s {
            "CRITICAL" => Some(Self::Critical),
            "HIGH" => Some(Self::High),
            "MEDIUM" => Some(Self::Medium),
            "LOW" => Some(Self::Low),
            "INFO" => Some(Self::Info),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AttackType {
    SqlInjection,
    Xss,
    Csrf,
    CommandInjection,
    PathTraversal,
}

impl AttackType {
    pub fn as_stable_str(&self) -> &'static str {
        match self {
            Self::SqlInjection => "SQL_INJECTION",
            Self::Xss => "XSS",
            Self::Csrf => "CSRF",
            Self::CommandInjection => "COMMAND_INJECTION",
            Self::PathTraversal => "PATH_TRAVERSAL",
        }
    }

    pub fn from_stable_str(s: &str) -> Option<Self> {
        match s {
            "SQL_INJECTION" => Some(Self::SqlInjection),
            "XSS" => Some(Self::Xss),
            "CSRF" => Some(Self::Csrf),
            "COMMAND_INJECTION" => Some(Self::CommandInjection),
            "PATH_TRAVERSAL" => Some(Self::PathTraversal),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DetectionMethod {
    Static,
    DynamicHttp,
    DynamicDom,
}

impl DetectionMethod {
    pub fn as_stable_str(&self) -> &'static str {
        match self {
            Self::Static => "STATIC",
            Self::DynamicHttp => "DYNAMIC_HTTP",
            Self::DynamicDom => "DYNAMIC_DOM",
        }
    }

    pub fn from_stable_str(s: &str) -> Option<Self> {
        match s {
            "STATIC" => Some(Self::Static),
            "DYNAMIC_HTTP" => Some(Self::DynamicHttp),
            "DYNAMIC_DOM" => Some(Self::DynamicDom),
            _ => None,
        }
    }
}
