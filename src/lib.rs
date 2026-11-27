//! Shield RPC: a JSON-RPC proxy that sits between a wallet and an Ethereum node and refuses
//! to forward transactions that send value or authority to known scam addresses or to
//! address-poisoning lookalikes of addresses the user already trusts.
//!
//! Module map:
//!
//! * [`tx`]: decodes submissions and extracts every [`tx::Counterparty`] (including token
//!   recipients, spenders and EIP-7702 delegates hidden in calldata).
//! * [`screen`]: the policy that decides whether those counterparties are acceptable.
//! * [`store`]: the persistent trusted-address book and alert-list cache.
//! * [`alert_list`]: fetching and parsing the external scam list.
//! * [`server`]: the axum HTTP layer and upstream forwarding.

pub mod alert_list;
pub mod jsonrpc;
pub mod screen;
pub mod server;
pub mod store;
pub mod tx;
