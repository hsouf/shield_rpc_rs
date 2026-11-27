//! Works out *who a transaction sends value or authority to*.
//!
//! Screening only the transaction's `to` field misses most real-world attacks: an ERC-20
//! transfer's `to` is the token contract, while the actual recipient sits in calldata. The
//! same goes for approvals (wallet drainers) and EIP-7702 delegations. This module turns a
//! send-style JSON-RPC call into the full list of [`Counterparty`]s that should be screened.

use std::fmt;

use alloy_consensus::{Transaction as _, TxEnvelope};
use alloy_eips::eip2718::{Decodable2718, Eip2718Error};
use alloy_primitives::{Address, Bytes, U256, hex};
use alloy_sol_types::{SolInterface, sol};
use serde::{Deserialize, Serialize};
use serde_json::Value;

sol! {
    /// Asset-moving functions shared by ERC-20, ERC-721 and ERC-1155.
    interface IAssetTransfers {
        function transfer(address to, uint256 amount);
        function transferFrom(address from, address to, uint256 amountOrId);
        function approve(address spender, uint256 amountOrId);
        function increaseAllowance(address spender, uint256 addedValue);
        function setApprovalForAll(address operator, bool approved);
        function safeTransferFrom(address from, address to, uint256 tokenId);
        function safeTransferFrom(address from, address to, uint256 tokenId, bytes data);
        function safeTransferFrom(address from, address to, uint256 id, uint256 amount, bytes data);
        function safeBatchTransferFrom(address from, address to, uint256[] ids, uint256[] amounts, bytes data);
    }
}

/// How an address is involved in a transaction.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    /// The transaction's `to` field: an EOA receiving ETH or the contract being called.
    Recipient,
    /// Receives tokens via `transfer`/`transferFrom`/`safeTransferFrom`.
    TokenRecipient,
    /// Granted an allowance via `approve`/`increaseAllowance`.
    Spender,
    /// Granted control over a whole collection via `setApprovalForAll`.
    Operator,
    /// Contract an EOA delegates its code to via an EIP-7702 authorization.
    Delegate,
}

impl fmt::Display for Role {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Recipient => "recipient",
            Self::TokenRecipient => "token recipient",
            Self::Spender => "token spender",
            Self::Operator => "NFT operator",
            Self::Delegate => "EIP-7702 delegate",
        })
    }
}

/// An address a transaction sends value or authority to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Counterparty {
    pub address: Address,
    pub role: Role,
}

#[derive(Debug, thiserror::Error)]
pub enum TxError {
    #[error("missing transaction parameter")]
    MissingParam,
    #[error("raw transaction is not valid hex")]
    Hex(#[from] hex::FromHexError),
    #[error("raw transaction could not be decoded")]
    Decode(#[from] Eip2718Error),
    #[error("invalid transaction object")]
    InvalidObject(#[from] serde_json::Error),
}

/// Returns the counterparties of a send-style call, or `None` for any other method.
///
/// Decoding failures are surfaced as errors so the caller can *fail closed*: a security
/// proxy must not forward a transaction it was unable to inspect.
pub fn inspect(method: &str, params: &Value) -> Result<Option<Vec<Counterparty>>, TxError> {
    let first = || params.get(0).ok_or(TxError::MissingParam);
    let raw = |v: &Value| v.as_str().map(decode_raw).ok_or(TxError::MissingParam)?;

    let tx = match method {
        "eth_sendRawTransaction" | "eth_sendPrivateRawTransaction" => raw(first()?)?,
        // Flashbots: `[{ "tx": "0x…", "maxBlockNumber": … }]`
        "eth_sendPrivateTransaction" => raw(first()?.get("tx").ok_or(TxError::MissingParam)?)?,
        "eth_sendTransaction" => {
            let req = TransactionRequest::deserialize(first()?)?;
            return Ok(Some(req.counterparties()));
        }
        _ => return Ok(None),
    };

    let delegates = tx
        .authorization_list()
        .unwrap_or_default()
        .iter()
        .map(|auth| auth.address);
    Ok(Some(counterparties(tx.to(), tx.input(), delegates)))
}

/// Decodes an EIP-2718 encoded transaction (legacy, 2930, 1559, 4844 with or without sidecar, 7702).
pub fn decode_raw(raw: &str) -> Result<TxEnvelope, TxError> {
    let bytes = hex::decode(raw)?;
    Ok(TxEnvelope::decode_2718_exact(&bytes)?)
}

/// The subset of an `eth_sendTransaction` object that matters for screening.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct TransactionRequest {
    to: Option<Address>,
    // Clients disagree on the name of this field; geth accepts both.
    input: Option<Bytes>,
    data: Option<Bytes>,
    #[serde(default)]
    authorization_list: Vec<AuthorizationRef>,
}

#[derive(Debug, Deserialize)]
struct AuthorizationRef {
    address: Address,
}

impl TransactionRequest {
    fn counterparties(&self) -> Vec<Counterparty> {
        let input = self.input.as_ref().or(self.data.as_ref());
        let delegates = self.authorization_list.iter().map(|a| a.address);
        counterparties(self.to, input.map_or(&[][..], |b| b), delegates)
    }
}

fn counterparties(
    to: Option<Address>,
    input: &[u8],
    delegates: impl IntoIterator<Item = Address>,
) -> Vec<Counterparty> {
    let mut out = Vec::new();
    // `to == None` is a contract deployment: there is no counterparty to screen.
    if let Some(to) = to {
        out.push(Counterparty {
            address: to,
            role: Role::Recipient,
        });
        out.extend(calldata_counterparty(input));
    }
    out.extend(delegates.into_iter().map(|address| Counterparty {
        address,
        role: Role::Delegate,
    }));
    out
}

/// Extracts the beneficiary of a well-known token call, if `input` is one.
fn calldata_counterparty(input: &[u8]) -> Option<Counterparty> {
    use IAssetTransfers::IAssetTransfersCalls as Call;

    let (address, role) = match Call::abi_decode(input).ok()? {
        Call::transfer(c) => (c.to, Role::TokenRecipient),
        Call::transferFrom(c) => (c.to, Role::TokenRecipient),
        Call::safeTransferFrom_0(c) => (c.to, Role::TokenRecipient),
        Call::safeTransferFrom_1(c) => (c.to, Role::TokenRecipient),
        Call::safeTransferFrom_2(c) => (c.to, Role::TokenRecipient),
        Call::safeBatchTransferFrom(c) => (c.to, Role::TokenRecipient),
        // Zero approvals and `setApprovalForAll(_, false)` *revoke* access: nothing to screen.
        Call::approve(c) if c.amountOrId != U256::ZERO => (c.spender, Role::Spender),
        Call::increaseAllowance(c) => (c.spender, Role::Spender),
        Call::setApprovalForAll(c) if c.approved => (c.operator, Role::Operator),
        Call::approve(_) | Call::setApprovalForAll(_) => return None,
    };
    Some(Counterparty { address, role })
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_consensus::{SignableTransaction, TxEip1559, TxEip7702, TxLegacy};
    use alloy_eips::eip2718::Encodable2718;
    use alloy_eips::eip7702::Authorization;
    use alloy_primitives::{Signature, TxKind, address};
    use alloy_sol_types::SolCall;
    use serde_json::json;

    const ALICE: Address = address!("0x1111111111111111111111111111111111111111");
    const TOKEN: Address = address!("0xdAC17F958D2ee523a2206206994597C13D831ec7");

    fn sig() -> Signature {
        Signature::new(U256::from(1), U256::from(1), false)
    }

    fn raw<T: SignableTransaction<Signature>>(tx: T) -> String
    where
        TxEnvelope: From<alloy_consensus::Signed<T>>,
    {
        hex::encode_prefixed(TxEnvelope::from(tx.into_signed(sig())).encoded_2718())
    }

    fn eip1559(to: TxKind, input: impl Into<Bytes>) -> String {
        raw(TxEip1559 {
            chain_id: 1,
            to,
            input: input.into(),
            ..Default::default()
        })
    }

    fn inspect_raw(raw: &str) -> Vec<Counterparty> {
        inspect("eth_sendRawTransaction", &json!([raw]))
            .unwrap()
            .unwrap()
    }

    #[test]
    fn non_send_methods_are_ignored() {
        assert!(
            inspect("eth_call", &json!([{"to": ALICE}]))
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn plain_eth_transfer() {
        let cps = inspect_raw(&eip1559(TxKind::Call(ALICE), Bytes::new()));
        assert_eq!(
            cps,
            [Counterparty {
                address: ALICE,
                role: Role::Recipient
            }]
        );
    }

    #[test]
    fn legacy_transactions_decode() {
        let tx = raw(TxLegacy {
            chain_id: Some(1),
            to: TxKind::Call(ALICE),
            ..Default::default()
        });
        assert_eq!(inspect_raw(&tx)[0].address, ALICE);
    }

    #[test]
    fn contract_creation_has_no_counterparty() {
        assert!(inspect_raw(&eip1559(TxKind::Create, vec![0x60, 0x80])).is_empty());
    }

    #[test]
    fn erc20_transfer_exposes_real_recipient() {
        let call = IAssetTransfers::transferCall {
            to: ALICE,
            amount: U256::from(1_000_000),
        };
        let cps = inspect_raw(&eip1559(TxKind::Call(TOKEN), call.abi_encode()));
        assert_eq!(cps.len(), 2);
        assert_eq!(cps[1].address, ALICE);
        assert_eq!(cps[1].role, Role::TokenRecipient);
    }

    #[test]
    fn approvals_expose_spender_but_revocations_do_not() {
        let approve = |amount| IAssetTransfers::approveCall {
            spender: ALICE,
            amountOrId: U256::from(amount),
        };
        let cps = inspect_raw(&eip1559(TxKind::Call(TOKEN), approve(1).abi_encode()));
        assert_eq!(cps[1].role, Role::Spender);

        let cps = inspect_raw(&eip1559(TxKind::Call(TOKEN), approve(0).abi_encode()));
        assert_eq!(cps.len(), 1, "revoking an approval is always safe");
    }

    #[test]
    fn eip7702_delegations_are_screened() {
        let auth = Authorization {
            chain_id: U256::from(1),
            address: ALICE,
            nonce: 0,
        }
        .into_signed(sig());
        let tx = raw(TxEip7702 {
            chain_id: 1,
            to: TOKEN,
            authorization_list: vec![auth],
            ..Default::default()
        });
        let cps = inspect_raw(&tx);
        assert!(cps.contains(&Counterparty {
            address: ALICE,
            role: Role::Delegate
        }));
    }

    #[test]
    fn eth_send_transaction_accepts_data_or_input() {
        let data = IAssetTransfers::transferCall {
            to: ALICE,
            amount: U256::from(1),
        }
        .abi_encode();
        for field in ["data", "input"] {
            let params =
                json!([{ "from": TOKEN, "to": TOKEN, field: hex::encode_prefixed(&data) }]);
            let cps = inspect("eth_sendTransaction", &params).unwrap().unwrap();
            assert_eq!(cps[1].address, ALICE, "field `{field}`");
        }
    }

    #[test]
    fn flashbots_private_transaction() {
        let tx = eip1559(TxKind::Call(ALICE), Bytes::new());
        let cps = inspect("eth_sendPrivateTransaction", &json!([{ "tx": tx }]))
            .unwrap()
            .unwrap();
        assert_eq!(cps[0].address, ALICE);
    }

    #[test]
    fn malformed_input_is_an_error_not_a_panic() {
        for params in [json!([]), json!([42]), json!(["0xzz"]), json!(["0x02c0"])] {
            assert!(
                inspect("eth_sendRawTransaction", &params).is_err(),
                "{params}"
            );
        }
        // Trailing garbage after a valid transaction must not be silently ignored.
        let padded = eip1559(TxKind::Call(ALICE), Bytes::new()) + "00";
        assert!(inspect("eth_sendRawTransaction", &json!([padded])).is_err());
    }
}
