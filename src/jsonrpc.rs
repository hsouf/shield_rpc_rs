//! Minimal JSON-RPC 2.0 types.
//!
//! Requests are kept as raw [`Value`]s so they can be forwarded upstream byte-for-byte
//! equivalent; [`Request`] is only a typed *view* used to decide how to treat a call.

use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Invalid JSON was received.
pub const PARSE_ERROR: i64 = -32700;
/// The JSON sent is not a valid request object.
pub const INVALID_REQUEST: i64 = -32600;
/// Invalid method parameters.
pub const INVALID_PARAMS: i64 = -32602;
/// The upstream node could not be reached or returned garbage (EIP-1474 "resource unavailable").
pub const RESOURCE_UNAVAILABLE: i64 = -32002;
/// The transaction was rejected by the shield (EIP-1474 "transaction rejected").
pub const TRANSACTION_REJECTED: i64 = -32003;

/// The parts of a JSON-RPC request the shield cares about.
#[derive(Debug, Deserialize)]
pub struct Request {
    /// Absent ids (notifications) deserialize as `null`.
    #[serde(default)]
    pub id: Value,
    pub method: String,
    #[serde(default)]
    pub params: Value,
}

/// A JSON-RPC error response.
#[derive(Debug, Serialize)]
pub struct ErrorResponse {
    jsonrpc: &'static str,
    id: Value,
    error: ErrorObject,
}

#[derive(Debug, Serialize)]
struct ErrorObject {
    code: i64,
    message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    data: Option<Value>,
}

impl ErrorResponse {
    pub fn new(id: Value, code: i64, message: impl Into<String>) -> Self {
        Self {
            jsonrpc: "2.0",
            id,
            error: ErrorObject {
                code,
                message: message.into(),
                data: None,
            },
        }
    }

    /// Attaches structured details for clients (the JSON-RPC `error.data` field).
    #[must_use]
    pub fn with_data(mut self, data: &impl Serialize) -> Self {
        self.error.data = serde_json::to_value(data).ok();
        self
    }
}

/// Best-effort extraction of a request id from something that failed to parse as a [`Request`].
#[must_use]
pub fn id_of(raw: &Value) -> Value {
    raw.get("id").cloned().unwrap_or(Value::Null)
}
