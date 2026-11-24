//! SGP.22 function execution errors (`header.functionExecutionStatus`).
//!
//! Subject/reason codes follow osmo-smdpp where it defines them, otherwise
//! SGP.22 §5.6 (ES9+) status codes.

use serde_json::{json, Value};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApiError {
    pub subject_code: &'static str,
    pub reason_code: &'static str,
    pub message: String,
}

impl std::fmt::Display for ApiError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} {} {}", self.subject_code, self.reason_code, self.message)
    }
}

impl std::error::Error for ApiError {}

impl ApiError {
    pub fn new(subject_code: &'static str, reason_code: &'static str, message: impl Into<String>) -> Self {
        ApiError { subject_code, reason_code, message: message.into() }
    }

    /// The JSON response body.
    pub fn to_json(&self) -> Value {
        json!({
            "header": {
                "functionExecutionStatus": {
                    "status": "Failed",
                    "statusCodeData": {
                        "subjectCode": self.subject_code,
                        "reasonCode": self.reason_code,
                        "message": self.message,
                    }
                }
            }
        })
    }

    // --- common errors
    pub fn invalid_param(name: &str) -> Self {
        Self::new("1.3.1", "2.1", format!("Invalid {name}"))
    }
    pub fn missing_param(name: &str) -> Self {
        Self::new("1.3.1", "2.2", format!("Mandatory element missing: {name}"))
    }
    pub fn unknown_transaction() -> Self {
        Self::new("8.10.1", "3.9", "Unknown")
    }
    pub fn matching_id_refused() -> Self {
        Self::new("8.2.6", "3.8", "Refused")
    }
    pub fn eid_refused() -> Self {
        Self::new("8.1.1", "3.8", "EID Refused")
    }
    pub fn order_expired() -> Self {
        Self::new("8.8.5", "4.10", "Time to Live Expired")
    }
    pub fn max_downloads() -> Self {
        Self::new("8.8.5", "6.4", "Maximum number of attempts exceeded")
    }
    pub fn no_profile_available(msg: &str) -> Self {
        Self::new("8.2", "3.7", format!("Unavailable: {msg}"))
    }
    pub fn euicc_verification(msg: &str) -> Self {
        Self::new("8.1", "6.1", format!("Verification failed ({msg})"))
    }
    pub fn internal() -> Self {
        Self::new("8.8", "4.2", "Execution error")
    }
}

impl From<anyhow::Error> for ApiError {
    fn from(e: anyhow::Error) -> Self {
        tracing::error!("internal error: {e:#}");
        ApiError::internal()
    }
}

impl From<crate::sql::Error> for ApiError {
    fn from(e: crate::sql::Error) -> Self {
        ApiError::from(anyhow::Error::from(e))
    }
}
