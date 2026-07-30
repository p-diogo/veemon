// SPDX-FileCopyrightText: 2024- Semiotic AI, Inc.
// SPDX-License-Identifier: Apache-2.0

//! Per-network verification against real chain data.
//!
//! See `tests/fixtures/README.md` for how the fixtures were produced and what
//! they do and do not establish.

use firehose_protos::{ChainConfig, EthBlock as Block};
use prost::Message;

/// Sepolia block 11,371,756 — 47 transactions: 6 EIP-155 legacy, 37 EIP-1559
/// and 4 EIP-4844, and deliberately no EIP-7702. Keeping type-4 out means this
/// fixture isolates the chain-config problem from set-code support.
const SEPOLIA: &[u8] = include_bytes!("fixtures/sepolia_11371756.binpb");

/// Mainnet block 4,369,999 — the last block before Byzantium, with 22 legacy
/// transactions. Their receipts use the pre-Byzantium encoding, which carries a
/// post-state root rather than a status flag.
const MAINNET_PRE_BYZANTIUM: &[u8] = include_bytes!("fixtures/mainnet_pre_byzantium_4369999.binpb");

fn sepolia_block() -> Block {
    Block::decode(SEPOLIA).expect("fixture decodes as sf.ethereum.type.v2.Block")
}

fn mainnet_pre_byzantium_block() -> Block {
    Block::decode(MAINNET_PRE_BYZANTIUM).expect("fixture decodes as sf.ethereum.type.v2.Block")
}

/// Guards the fixture: EIP-155 legacy transactions are the ones whose `v`
/// encodes the chain id, and a multi-byte `v` is what a single-byte read cannot
/// represent. Without them the fixture would not exercise the fix.
#[test]
fn sepolia_fixture_carries_multi_byte_eip155_signatures() {
    let block = sepolia_block();

    assert_eq!(block.number, 11_371_756);
    assert_eq!(block.transaction_traces.len(), 47);

    let legacy = block
        .transaction_traces
        .iter()
        .filter(|trace| trace.r#type == 0)
        .count();
    assert_eq!(legacy, 6);

    // Sepolia's EIP-155 v is 11155111 * 2 + 35 + parity = 22,310,257 or
    // 22,310,258, which needs four bytes.
    let multi_byte_v = block
        .transaction_traces
        .iter()
        .filter(|trace| trace.v.len() > 1)
        .count();
    assert_eq!(multi_byte_v, 6);

    // Type-4 is fix (a)'s concern; this fixture must stay clear of it.
    assert!(block.transaction_traces.iter().all(|t| t.r#type != 4));
}

#[test]
fn sepolia_block_verifies_with_sepolia_config() {
    let block = sepolia_block();
    let cfg = ChainConfig::sepolia();

    assert!(block.transaction_root_is_verified_with(&cfg));
    assert!(block.receipt_root_is_verified_with(&cfg));
    assert!(block.block_hash_is_verified());
}

/// The negative case that proves the config is load-bearing rather than
/// decorative: the same bytes, read as mainnet, must fail.
///
/// It fails for two independent reasons. The legacy transactions' `v` encodes
/// chain 11155111, which does not match, and the typed transactions would be
/// rebuilt with chain id 1, changing their signed payload.
#[test]
fn sepolia_block_does_not_verify_with_mainnet_config() {
    let block = sepolia_block();
    let cfg = ChainConfig::mainnet();

    assert!(
        !block.transaction_root_is_verified_with(&cfg),
        "a Sepolia block must not verify against mainnet parameters"
    );
}

/// The no-argument methods keep their old mainnet behaviour, so existing
/// callers are unaffected.
#[test]
fn default_methods_still_assume_mainnet() {
    assert!(!sepolia_block().transaction_root_is_verified());
}

/// Receipts are encoded differently either side of Byzantium, so the last
/// pre-Byzantium block is the boundary case for `byzantium_activation_block`.
#[test]
fn pre_byzantium_mainnet_block_still_verifies() {
    let block = mainnet_pre_byzantium_block();
    let cfg = ChainConfig::mainnet();

    assert_eq!(block.number, 4_369_999);
    assert!(!block.transaction_traces.is_empty());
    assert!(block.receipt_root_is_verified_with(&cfg));
    assert!(block.transaction_root_is_verified_with(&cfg));
    assert!(block.block_hash_is_verified());
}

/// Reading the same pre-Byzantium block under a config that has no Byzantium
/// activation height selects the post-Byzantium receipt encoding, which is
/// wrong for it. This is exactly what a network launched after the fork needs
/// to get right, and what a hardcoded constant got wrong in the other
/// direction: Hoodi's whole history sits below mainnet's activation height.
#[test]
fn pre_byzantium_receipts_need_the_pre_byzantium_encoding() {
    let block = mainnet_pre_byzantium_block();

    let as_mainnet = block.calculate_receipt_root_with(&ChainConfig::mainnet());
    let as_post_byzantium = block.calculate_receipt_root_with(&ChainConfig::sepolia());

    assert_ne!(
        as_mainnet.unwrap(),
        as_post_byzantium.unwrap(),
        "the two receipt encodings must not agree, or the fixture proves nothing"
    );
}
