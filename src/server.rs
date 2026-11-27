//! HTTP layer: accepts JSON-RPC, screens transaction submissions, forwards everything else.

use std::sync::Arc;

use axum::Router;
use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, Query, State};
use axum::http::{Request as HttpRequest, StatusCode};
use axum::response::{IntoResponse, Json, Response};
use axum::routing::{get, post};
use futures_util::future::join_all;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tower_http::trace::TraceLayer;
use url::Url;

use crate::jsonrpc::{
    ErrorResponse, INVALID_PARAMS, INVALID_REQUEST, PARSE_ERROR, RESOURCE_UNAVAILABLE, Request,
    TRANSACTION_REJECTED, id_of,
};
use crate::screen::Screener;
use crate::store::AddressBook;
use crate::tx;

/// Large enough for a blob transaction with a full EIP-7594 sidecar, hex encoded.
pub const MAX_BODY_BYTES: usize = 16 * 1024 * 1024;
/// Upper bound on calls per batch, so one request can't fan out unboundedly upstream.
pub const MAX_BATCH_SIZE: usize = 100;

#[derive(Debug, Clone)]
pub struct Config {
    /// Node used when the request doesn't name one with `?rpc=`.
    pub default_upstream: Url,
    /// Whether clients may pick their own upstream with `?rpc=`.
    pub allow_upstream_override: bool,
}

/// Shared application state. Cloning is cheap.
#[derive(Clone)]
pub struct AppState(Arc<Inner>);

struct Inner {
    config: Config,
    http: reqwest::Client,
    screener: Screener,
    book: AddressBook,
}

pub fn router(state: AppState) -> Router {
    Router::new()
        .route("/", post(handle_rpc))
        // Path used by earlier versions; kept so existing wallet configs keep working.
        .route("/shield", post(handle_rpc))
        .route("/health", get(health))
        .layer(DefaultBodyLimit::max(MAX_BODY_BYTES))
        .layer(
            // Record the path only: the query string can carry an upstream URL with an API key.
            TraceLayer::new_for_http().make_span_with(|req: &HttpRequest<_>| {
                tracing::info_span!("request", method = %req.method(), path = req.uri().path())
            }),
        )
        .with_state(state)
}

#[derive(Debug, Deserialize)]
struct UpstreamQuery {
    rpc: Option<String>,
}

async fn handle_rpc(
    State(state): State<AppState>,
    Query(query): Query<UpstreamQuery>,
    body: Bytes,
) -> Response {
    let upstream = match state.resolve_upstream(query.rpc.as_deref()) {
        Ok(url) => url,
        Err(message) => {
            let error = ErrorResponse::new(Value::Null, INVALID_REQUEST, message);
            return (StatusCode::BAD_REQUEST, Json(error)).into_response();
        }
    };

    let payload: Value = match serde_json::from_slice(&body) {
        Ok(payload) => payload,
        Err(e) => {
            let error = ErrorResponse::new(Value::Null, PARSE_ERROR, format!("parse error: {e}"));
            return Json(error).into_response();
        }
    };

    match payload {
        Value::Array(calls) if calls.is_empty() || calls.len() > MAX_BATCH_SIZE => {
            let message = format!("batch must contain 1 to {MAX_BATCH_SIZE} calls");
            Json(ErrorResponse::new(Value::Null, INVALID_REQUEST, message)).into_response()
        }
        Value::Array(calls) => {
            let responses = join_all(calls.into_iter().map(|c| state.handle_call(c, &upstream)));
            Json(responses.await).into_response()
        }
        call => Json(state.handle_call(call, &upstream).await).into_response(),
    }
}

async fn health(State(state): State<AppState>) -> Json<Value> {
    Json(json!({
        "status": "ok",
        "flagged_addresses": state.0.screener.flagged_count(),
        "trusted_addresses": state.0.book.trusted_count(),
    }))
}

/// One call's response: either the upstream's, passed through untouched, or our own error.
#[derive(Debug, Serialize)]
#[serde(untagged)]
enum Reply {
    Upstream(Value),
    Error(ErrorResponse),
}

impl From<ErrorResponse> for Reply {
    fn from(error: ErrorResponse) -> Self {
        Self::Error(error)
    }
}

#[derive(Debug, thiserror::Error)]
enum UpstreamError {
    #[error("upstream node unreachable")]
    Transport(#[source] reqwest::Error),
    #[error("upstream node returned a non-JSON-RPC response (HTTP {0})")]
    InvalidResponse(StatusCode),
}

impl From<reqwest::Error> for UpstreamError {
    fn from(e: reqwest::Error) -> Self {
        // Never echo the upstream URL back to clients or into logs: it often embeds an API key.
        Self::Transport(e.without_url())
    }
}

impl AppState {
    #[must_use]
    pub fn new(
        config: Config,
        http: reqwest::Client,
        screener: Screener,
        book: AddressBook,
    ) -> Self {
        Self(Arc::new(Inner {
            config,
            http,
            screener,
            book,
        }))
    }

    fn resolve_upstream(&self, requested: Option<&str>) -> Result<Url, String> {
        let Some(raw) = requested else {
            return Ok(self.0.config.default_upstream.clone());
        };
        if !self.0.config.allow_upstream_override {
            return Err("custom upstream RPCs (`?rpc=`) are disabled on this server".into());
        }
        let url = Url::parse(raw).map_err(|e| format!("invalid `rpc` URL: {e}"))?;
        if !matches!(url.scheme(), "http" | "https") {
            return Err("`rpc` must be an http(s) URL".into());
        }
        Ok(url)
    }

    /// Handles one call of a (possibly batched) request. Always produces a JSON-RPC response.
    async fn handle_call(&self, call: Value, upstream: &Url) -> Reply {
        let req = match Request::deserialize(&call) {
            Ok(req) => req,
            Err(e) => {
                let message = format!("invalid request: {e}");
                return ErrorResponse::new(id_of(&call), INVALID_REQUEST, message).into();
            }
        };

        let counterparties = match tx::inspect(&req.method, &req.params) {
            Ok(counterparties) => counterparties,
            Err(e) => {
                // Fail closed: never forward a transaction we couldn't inspect.
                let error = display_chain(&e);
                tracing::warn!(method = %req.method, %error, "rejected uninspectable transaction");
                return ErrorResponse::new(req.id, INVALID_PARAMS, error).into();
            }
        };

        if let Some(counterparties) = &counterparties
            && let Err(reason) = self
                .0
                .book
                .with_trusted(|trusted| self.0.screener.check(counterparties, trusted))
        {
            tracing::warn!(method = %req.method, %reason, "blocked transaction");
            let message = format!("shield-rpc blocked this transaction: {reason}");
            return ErrorResponse::new(req.id, TRANSACTION_REJECTED, message)
                .with_data(&reason)
                .into();
        }

        let response = match self.forward(&call, upstream).await {
            Ok(response) => response,
            Err(e) => {
                let error = display_chain(&e);
                tracing::warn!(method = %req.method, %error, "upstream request failed");
                return ErrorResponse::new(req.id, RESOURCE_UNAVAILABLE, error).into();
            }
        };

        // Only learn from transactions the node actually accepted.
        if let Some(counterparties) = counterparties
            && response.get("error").is_none()
            && response.get("result").is_some()
        {
            let addresses = counterparties.into_iter().map(|cp| cp.address);
            if let Err(e) = self.0.book.trust(addresses).await {
                tracing::error!(error = %e, "failed to persist trusted addresses");
            }
        }

        Reply::Upstream(response)
    }

    async fn forward(&self, call: &Value, upstream: &Url) -> Result<Value, UpstreamError> {
        let response = self.0.http.post(upstream.clone()).json(call).send().await?;
        let status = response.status();
        let body = response.bytes().await?;
        // Pass JSON bodies through regardless of status: nodes often pair 4xx/5xx with a
        // perfectly good JSON-RPC error object the wallet should see.
        serde_json::from_slice(&body).map_err(|_| UpstreamError::InvalidResponse(status))
    }
}

/// Renders an error and its sources as `outer: inner: innermost`.
fn display_chain(e: &dyn std::error::Error) -> String {
    let mut out = e.to_string();
    let mut source = e.source();
    while let Some(inner) = source {
        out.push_str(": ");
        out.push_str(&inner.to_string());
        source = inner.source();
    }
    out
}
