//! End-to-end tests: a real shield server in front of a mock upstream node.

use std::collections::HashSet;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use alloy_consensus::{SignableTransaction, TxEip1559, TxEnvelope};
use alloy_eips::eip2718::Encodable2718;
use alloy_primitives::{Address, Signature, TxKind, U256, address, hex};
use axum::Json;
use axum::extract::State;
use axum::routing::post;
use serde_json::{Value, json};
use shield_rpc::screen::{LookalikePolicy, Screener};
use shield_rpc::server::{self, AppState};
use shield_rpc::store::AddressBook;
use tokio::net::TcpListener;

const SCAMMER: Address = address!("0x000000000000000000000000000000000000dead");
const FRIEND: Address = address!("0x58acd5e031db6aedfcbfe68f08b551c742f3bd3d");
const POISON: Address = address!("0x58ac00000000000000000000000000000000bd3d");
const STRANGER: Address = address!("0x1234567890123456789012345678901234567890");

/// Records every call it receives and answers each with `"result": "0xok"`.
#[derive(Clone, Default)]
struct MockNode {
    received: Arc<Mutex<Vec<Value>>>,
}

impl MockNode {
    fn methods(&self) -> Vec<String> {
        let received = self.received.lock().unwrap();
        received
            .iter()
            .map(|c| c["method"].as_str().unwrap().to_owned())
            .collect()
    }
}

async fn mock_handler(State(node): State<MockNode>, Json(call): Json<Value>) -> Json<Value> {
    let id = call["id"].clone();
    node.received.lock().unwrap().push(call);
    Json(json!({ "jsonrpc": "2.0", "id": id, "result": "0xok" }))
}

async fn spawn(app: axum::Router) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    addr
}

struct Harness {
    shield: String,
    node: MockNode,
    http: reqwest::Client,
}

impl Harness {
    async fn new() -> Self {
        let node = MockNode::default();
        let node_addr = spawn(
            axum::Router::new()
                .route("/", post(mock_handler))
                .with_state(node.clone()),
        )
        .await;

        let config = server::Config {
            default_upstream: format!("http://{node_addr}/").parse().unwrap(),
            allow_upstream_override: true,
        };
        let screener = Screener::new(HashSet::from([SCAMMER]), LookalikePolicy::default());
        let book = AddressBook::open(":memory:").unwrap();
        let http = reqwest::Client::new();
        let state = AppState::new(config, http.clone(), screener, book);
        let shield_addr = spawn(server::router(state)).await;

        Self {
            shield: format!("http://{shield_addr}"),
            node,
            http,
        }
    }

    async fn post(&self, path: &str, body: &Value) -> Value {
        self.http
            .post(format!("{}{path}", self.shield))
            .json(body)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap()
    }

    async fn rpc(&self, body: &Value) -> Value {
        self.post("/", body).await
    }

    async fn send_eth(&self, to: Address) -> Value {
        self.rpc(&json!({
            "jsonrpc": "2.0", "id": "send-1",
            "method": "eth_sendRawTransaction", "params": [raw_tx(to)],
        }))
        .await
    }
}

fn raw_tx(to: Address) -> String {
    let tx = TxEip1559 {
        chain_id: 1,
        to: TxKind::Call(to),
        value: U256::from(10).pow(U256::from(18)),
        ..Default::default()
    };
    let signed = tx.into_signed(Signature::new(U256::from(1), U256::from(1), false));
    hex::encode_prefixed(TxEnvelope::from(signed).encoded_2718())
}

#[tokio::test]
async fn non_transaction_calls_pass_through_untouched() {
    let h = Harness::new().await;
    // Object and boolean params, string id: all rejected by the original implementation.
    let call = json!({
        "jsonrpc": "2.0", "id": "abc", "method": "eth_call",
        "params": [{ "to": SCAMMER, "data": "0x" }, "latest"],
    });
    let response = h.rpc(&call).await;
    assert_eq!(response["result"], "0xok");
    assert_eq!(response["id"], "abc");
    assert_eq!(h.node.received.lock().unwrap()[0], call);
}

#[tokio::test]
async fn flagged_recipient_is_blocked_and_never_forwarded() {
    let h = Harness::new().await;
    let response = h.send_eth(SCAMMER).await;

    assert_eq!(response["id"], "send-1", "error must echo the request id");
    assert_eq!(response["error"]["code"], -32003);
    assert_eq!(response["error"]["data"]["reason"], "flagged_address");
    assert!(h.node.methods().is_empty());
}

#[tokio::test]
async fn address_poisoning_is_blocked_after_learning_a_real_address() {
    let h = Harness::new().await;

    assert_eq!(h.send_eth(FRIEND).await["result"], "0xok");
    let response = h.send_eth(POISON).await;
    assert_eq!(response["error"]["data"]["reason"], "lookalike");
    assert_eq!(
        response["error"]["data"]["resembles"],
        json!(FRIEND),
        "error should name the address being imitated"
    );

    // Sending to the real friend again and to unrelated addresses still works.
    assert_eq!(h.send_eth(FRIEND).await["result"], "0xok");
    assert_eq!(h.send_eth(STRANGER).await["result"], "0xok");
    assert_eq!(h.node.methods().len(), 3);
}

#[tokio::test]
async fn health_reports_learned_addresses() {
    let h = Harness::new().await;
    h.send_eth(FRIEND).await;
    let health: Value = h
        .http
        .get(format!("{}/health", h.shield))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(health["trusted_addresses"], 1);
    assert_eq!(health["flagged_addresses"], 1);
}

#[tokio::test]
async fn batches_are_screened_per_call() {
    let h = Harness::new().await;
    let batch = json!([
        { "jsonrpc": "2.0", "id": 1, "method": "eth_blockNumber" },
        { "jsonrpc": "2.0", "id": 2, "method": "eth_sendRawTransaction", "params": [raw_tx(SCAMMER)] },
        { "jsonrpc": "2.0", "id": 3, "method": "eth_getBlockByNumber", "params": ["latest", false] },
    ]);
    let responses = h.rpc(&batch).await;
    let responses = responses.as_array().unwrap();

    assert_eq!(responses.len(), 3);
    assert_eq!(responses[0]["result"], "0xok");
    assert_eq!(responses[1]["error"]["code"], -32003);
    assert_eq!(responses[2]["result"], "0xok");
    assert_eq!(
        h.node.methods(),
        ["eth_blockNumber", "eth_getBlockByNumber"]
    );
}

#[tokio::test]
async fn malformed_input_gets_json_rpc_errors() {
    let h = Harness::new().await;

    let garbage = h
        .http
        .post(&h.shield)
        .body("{not json")
        .send()
        .await
        .unwrap()
        .json::<Value>()
        .await
        .unwrap();
    assert_eq!(garbage["error"]["code"], -32700);

    let bad_tx = h
        .rpc(&json!({ "jsonrpc": "2.0", "id": 7, "method": "eth_sendRawTransaction", "params": ["0xnope"] }))
        .await;
    assert_eq!(bad_tx["error"]["code"], -32602);
    assert_eq!(bad_tx["id"], 7);

    assert_eq!(h.rpc(&json!([])).await["error"]["code"], -32600);
    assert!(h.node.methods().is_empty());
}

#[tokio::test]
async fn upstream_override_and_legacy_path() {
    let h = Harness::new().await;
    let call = json!({ "jsonrpc": "2.0", "id": 1, "method": "eth_chainId" });

    // Legacy `/shield` path still works.
    assert_eq!(h.post("/shield", &call).await["result"], "0xok");

    // Non-http schemes are refused.
    let response = h
        .http
        .post(format!("{}/?rpc=file:///etc/passwd", h.shield))
        .json(&call)
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 400);

    // An unreachable upstream yields a JSON-RPC error that doesn't leak the URL.
    let response = h
        .post("/?rpc=http://127.0.0.1:1/?apikey=SECRET", &call)
        .await;
    assert_eq!(response["error"]["code"], -32002);
    assert!(!response.to_string().contains("SECRET"));
}
