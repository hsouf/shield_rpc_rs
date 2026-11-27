# Shield RPC

A JSON-RPC proxy that sits between your wallet and an Ethereum node and **refuses to forward
transactions that send funds or permissions to scam addresses**. That covers addresses on a public
alert list and *address-poisoning* lookalikes of addresses you already use.

```
wallet ──► shield-rpc ──► upstream node (default: Flashbots Protect)
              │
              ├─ decode tx, find every counterparty (incl. calldata + EIP-7702)
              ├─ on alert list?          → reject (-32003)
              ├─ lookalike of a trusted? → reject (-32003)
              └─ forward; on success, remember counterparties as trusted
```

## What it catches

| Attack | How Shield detects it |
|---|---|
| Sending to a known scam address | Counterparties are checked against the community-curated [Forta / CertiK / PeckShield / BlockSec alert list](https://github.com/forta-network/starter-kits/blob/1131fb4a3221c611d931c7b212fb6a4077934d6b/scam-detector-py/manual_alert_list.tsv) (≈3.2k addresses). |
| **Address poisoning**: a vanity address matching the start and end of one you trust, planted in your history to be copy-pasted | Every counterparty of an accepted transaction goes into a local address book. A *new* address that shares ≥3 leading **and** ≥3 trailing hex characters with a trusted one is rejected, and the error names the address it imitates. |
| Token transfers to bad recipients | ERC-20/721/1155 `transfer`, `transferFrom`, `safeTransferFrom`, `safeBatchTransferFrom` calldata is decoded. The real recipient is screened, not just the token contract. |
| Wallet-drainer approvals | `approve`, `increaseAllowance`, `setApprovalForAll` spenders and operators are screened. Revocations (`approve(x, 0)`, `setApprovalForAll(x, false)`) are always allowed. |
| Malicious EIP-7702 delegation | Every delegate in a type-4 transaction's authorization list is screened. |

Screened methods: `eth_sendRawTransaction`, `eth_sendTransaction`, and Flashbots'
`eth_sendPrivateTransaction` / `eth_sendPrivateRawTransaction`. Every other call is forwarded as-is.

A blocked call returns a standard JSON-RPC error that wallets display, plus structured `data` that a
frontend can act on:

```json
{
  "jsonrpc": "2.0", "id": 1,
  "error": {
    "code": -32003,
    "message": "shield-rpc blocked this transaction: recipient 0x58AC00000000000000000000000000000000Bd3d looks like trusted address 0x58acD5E031Db6aEDfCbFe68F08B551C742f3bd3d (first 4 and last 4 hex characters match): possible address poisoning",
    "data": {
      "reason": "lookalike",
      "role": "recipient",
      "address": "0x58ac00000000000000000000000000000000bd3d",
      "resembles": "0x58acd5e031db6aedfcbfe68f08b551c742f3bd3d",
      "matching_prefix": 4,
      "matching_suffix": 4
    }
  }
}
```

## Running

```sh
cargo run --release
# then point your wallet's custom RPC at:
#   http://127.0.0.1:3030                         (uses the default upstream)
#   http://127.0.0.1:3030/?rpc=https://your.node  (per-request upstream)
```

All options can also be set by environment variable (`cargo run -- --help`):

| Flag | Env | Default |
|---|---|---|
| `--listen` | `SHIELD_LISTEN` | `127.0.0.1:3030` |
| `--upstream` | `SHIELD_UPSTREAM` | `https://rpc.flashbots.net/fast` |
| `--disable-rpc-override` | `SHIELD_DISABLE_RPC_OVERRIDE` | off |
| `--db` | `SHIELD_DB` | `shield.db` |
| `--alert-list` (URL or file) | `SHIELD_ALERT_LIST` | Forta manual alert list |
| `--min-prefix` / `--min-suffix` | `SHIELD_MIN_PREFIX` / `SHIELD_MIN_SUFFIX` | `3` / `3` |
| `--upstream-timeout` (s) | `SHIELD_UPSTREAM_TIMEOUT` | `30` |

Logging uses `RUST_LOG` (default `shield_rpc=info,tower_http=info`). `GET /health` reports list sizes.

```sh
cargo test     # unit tests + end-to-end tests against a mock node
```

## Design notes

- **Fail closed.** A send that can't be decoded is rejected, not forwarded. A security proxy that
  waves through what it doesn't understand is a bypass.
- **Learn only from success.** Counterparties become trusted only after the upstream node accepts
  the transaction, so a rejected or failed send can't seed the address book.
- **Lookalike thresholds.** Requiring 3 + 3 matching hex characters makes an accidental collision
  between two unrelated addresses roughly a 1-in-16.7-million event. Real poisoning addresses
  (typically 4+ characters at each end) still get caught. The original version matched on just
  1 + 1 characters, which flagged about 1 in 256 legitimate addresses per trusted entry.
- **No disk on the hot path.** The alert list and address book live in memory. New trusted
  addresses are written through to SQLite on a blocking thread (`spawn_blocking`), never on the
  async runtime.
- **Survives list outages.** The last successfully fetched alert list is cached in SQLite and used
  if the list's host is unreachable at startup.
- **Doesn't leak your RPC key.** Private RPC URLs often embed API keys, so upstream errors are
  stripped of URLs and request logs record only the path, never the query string.
- **Transparent proxying.** Requests and upstream responses pass through untouched, including
  batches, string/null ids, and JSON error bodies on non-2xx statuses. Blocked or invalid calls in
  a batch get their own error entries while the rest of the batch still goes through.

### Layout

```
src/
  main.rs        CLI, startup, alert-list fallback, graceful shutdown
  server.rs      axum routes, per-call pipeline, upstream forwarding
  tx.rs          tx decoding (alloy, all EIP-2718 types) + counterparty extraction
  screen.rs      alert-list and lookalike policy (pure, storage-free)
  store.rs       SQLite-backed address book and alert-list cache
  alert_list.rs  fetching/parsing the TSV alert list
  jsonrpc.rs     JSON-RPC 2.0 types and error codes
tests/proxy.rs   end-to-end tests: real server, mock upstream node
```

## Limitations and roadmap

- **No user override yet.** A blocked lookalike can't be force-sent. The intended flow is a
  frontend confirmation that adds the address to the trusted book.
- **Off-chain signatures aren't screened.** `eth_signTypedData_v4` (Permit / Permit2) is the other
  big drainer vector. Decoding typed-data spenders is the natural next step.
- **Calldata coverage is pattern-based.** Recipients hidden inside multicalls, routers or
  smart-account `execute` batches aren't extracted.
- **Static alert list.** It's fetched once at startup; periodic refresh would be better.
- Planned: an optional delay before forwarding, so a just-sent transaction can still be cancelled.
