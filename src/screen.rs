//! The screening policy: known-bad addresses and address-poisoning lookalikes.
//!
//! Address poisoning works because wallets truncate addresses to something like
//! `0x1234…cdef`. Attackers grind vanity addresses that share the first and last few hex
//! characters with an address the victim already uses, then seed the victim's history with
//! it, hoping it gets copy-pasted. The defence is to remember the addresses the user has
//! transacted with and refuse *new* addresses that match one of them at both ends.

use std::collections::HashSet;

use alloy_primitives::Address;
use serde::Serialize;

use crate::tx::{Counterparty, Role};

/// Number of hex characters in an address (excluding `0x`).
pub const ADDRESS_NIBBLES: usize = Address::len_bytes() * 2;

/// How many leading *and* trailing hex characters a new address must share with a trusted
/// one to be considered a lookalike.
///
/// With the defaults (3 + 3) the chance that an unrelated random address collides with a
/// given trusted address is 16⁻⁶ ≈ 1 in 16.7 million, while real poisoning addresses
/// (which typically match 4+ characters on each end) are still caught.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LookalikePolicy {
    pub min_prefix: usize,
    pub min_suffix: usize,
}

impl Default for LookalikePolicy {
    fn default() -> Self {
        Self {
            min_prefix: 3,
            min_suffix: 3,
        }
    }
}

/// Why a transaction was blocked. Serialized into the JSON-RPC error's `data` field so a
/// wallet or frontend can render a useful warning.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, thiserror::Error)]
#[serde(tag = "reason", rename_all = "snake_case")]
pub enum BlockReason {
    #[error("{role} {address} is on the scam alert list")]
    FlaggedAddress { address: Address, role: Role },

    #[error(
        "{role} {address} looks like trusted address {resembles} \
         (first {matching_prefix} and last {matching_suffix} hex characters match): \
         possible address poisoning"
    )]
    Lookalike {
        address: Address,
        role: Role,
        resembles: Address,
        matching_prefix: usize,
        matching_suffix: usize,
    },
}

/// Stateless screening rules. Trusted addresses are passed in so the policy can be tested
/// without any storage.
#[derive(Debug, Clone)]
pub struct Screener {
    flagged: HashSet<Address>,
    policy: LookalikePolicy,
}

impl Screener {
    #[must_use]
    pub fn new(flagged: HashSet<Address>, policy: LookalikePolicy) -> Self {
        Self { flagged, policy }
    }

    #[must_use]
    pub fn flagged_count(&self) -> usize {
        self.flagged.len()
    }

    /// Checks every counterparty against the alert list first, then against the trusted
    /// set for lookalikes. Returns the first problem found.
    pub fn check(
        &self,
        counterparties: &[Counterparty],
        trusted: &HashSet<Address>,
    ) -> Result<(), BlockReason> {
        if let Some(cp) = counterparties
            .iter()
            .find(|cp| self.flagged.contains(&cp.address))
        {
            return Err(BlockReason::FlaggedAddress {
                address: cp.address,
                role: cp.role,
            });
        }

        for cp in counterparties {
            if trusted.contains(&cp.address) {
                continue;
            }
            if let Some(m) = find_lookalike(cp.address, trusted, self.policy) {
                return Err(BlockReason::Lookalike {
                    address: cp.address,
                    role: cp.role,
                    resembles: m.trusted,
                    matching_prefix: m.prefix,
                    matching_suffix: m.suffix,
                });
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Lookalike {
    trusted: Address,
    prefix: usize,
    suffix: usize,
}

/// Finds the trusted address that `candidate` most closely imitates, if any meets the policy.
///
/// This is a linear scan, which is the right trade-off for a personal address book of at most
/// a few thousand entries (each comparison is a handful of byte compares, no allocation).
fn find_lookalike(
    candidate: Address,
    trusted: &HashSet<Address>,
    policy: LookalikePolicy,
) -> Option<Lookalike> {
    trusted
        .iter()
        .filter(|&&t| t != candidate)
        .filter_map(|&t| {
            let prefix = common_prefix_nibbles(&candidate, &t);
            if prefix < policy.min_prefix {
                return None;
            }
            let suffix = common_suffix_nibbles(&candidate, &t);
            (suffix >= policy.min_suffix).then_some(Lookalike {
                trusted: t,
                prefix,
                suffix,
            })
        })
        // Report the closest match; break ties deterministically.
        .max_by_key(|m| (m.prefix + m.suffix, m.trusted))
}

/// Number of identical leading hex characters.
fn common_prefix_nibbles(a: &Address, b: &Address) -> usize {
    let mut n = 0;
    for (x, y) in a.iter().zip(b.iter()) {
        if x == y {
            n += 2;
        } else {
            n += usize::from(x >> 4 == y >> 4);
            break;
        }
    }
    n
}

/// Number of identical trailing hex characters.
fn common_suffix_nibbles(a: &Address, b: &Address) -> usize {
    let mut n = 0;
    for (x, y) in a.iter().rev().zip(b.iter().rev()) {
        if x == y {
            n += 2;
        } else {
            n += usize::from(x & 0x0f == y & 0x0f);
            break;
        }
    }
    n
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_primitives::address;

    const FRIEND: Address = address!("0x58acd5e031db6aedfcbfe68f08b551c742f3bd3d");
    /// Grinded to match FRIEND's first 4 and last 4 characters.
    const POISON: Address = address!("0x58ac00000000000000000000000000000000bd3d");

    fn screener() -> Screener {
        Screener::new(HashSet::new(), LookalikePolicy::default())
    }

    fn to(address: Address) -> [Counterparty; 1] {
        [Counterparty {
            address,
            role: Role::Recipient,
        }]
    }

    #[test]
    fn nibble_matching() {
        let a = address!("0xabcdef0000000000000000000000000000123456");
        let b = address!("0xabcd1f0000000000000000000000000000f2a456");
        assert_eq!(common_prefix_nibbles(&a, &b), 4);
        assert_eq!(common_suffix_nibbles(&a, &b), 3);
        assert_eq!(common_prefix_nibbles(&a, &a), ADDRESS_NIBBLES);
        // Odd-length match: same high nibble, different low nibble.
        let c = address!("0xabcde00000000000000000000000000000000000");
        assert_eq!(common_prefix_nibbles(&a, &c), 5);
    }

    #[test]
    fn detects_poisoning_address() {
        let trusted = HashSet::from([FRIEND]);
        let err = screener().check(&to(POISON), &trusted).unwrap_err();
        assert_eq!(
            err,
            BlockReason::Lookalike {
                address: POISON,
                role: Role::Recipient,
                resembles: FRIEND,
                matching_prefix: 4,
                matching_suffix: 4,
            }
        );
    }

    #[test]
    fn trusted_address_itself_is_allowed() {
        let trusted = HashSet::from([FRIEND]);
        assert!(screener().check(&to(FRIEND), &trusted).is_ok());
    }

    /// Regression: the original implementation flagged any address sharing just the first
    /// and last hex character with a trusted one (a ~1/256 false-positive rate per entry).
    #[test]
    fn weak_resemblance_is_not_flagged() {
        let trusted = HashSet::from([FRIEND]);
        let similar_ends = address!("0x5800000000000000000000000000000000000d3d");
        assert!(screener().check(&to(similar_ends), &trusted).is_ok());
    }

    #[test]
    fn prefix_only_or_suffix_only_is_not_flagged() {
        let trusted = HashSet::from([FRIEND]);
        let prefix_only = address!("0x58acd5e031db6aedfcbfe68f08b551c742f30000");
        let suffix_only = address!("0x000000e031db6aedfcbfe68f08b551c742f3bd3d");
        assert!(screener().check(&to(prefix_only), &trusted).is_ok());
        assert!(screener().check(&to(suffix_only), &trusted).is_ok());
    }

    #[test]
    fn flagged_addresses_are_blocked_even_if_trusted() {
        let screener = Screener::new(HashSet::from([FRIEND]), LookalikePolicy::default());
        let err = screener
            .check(&to(FRIEND), &HashSet::from([FRIEND]))
            .unwrap_err();
        assert!(matches!(err, BlockReason::FlaggedAddress { .. }));
    }

    #[test]
    fn reason_serializes_for_clients() {
        let reason = BlockReason::FlaggedAddress {
            address: FRIEND,
            role: Role::Spender,
        };
        let json = serde_json::to_value(&reason).unwrap();
        assert_eq!(json["reason"], "flagged_address");
        assert_eq!(json["role"], "spender");
    }
}
