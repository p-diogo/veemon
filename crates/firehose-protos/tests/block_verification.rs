// SPDX-FileCopyrightText: 2024- Semiotic AI, Inc.
// SPDX-License-Identifier: Apache-2.0

//! Whole-block reconstruction checks against real chain data.
//!
//! See `tests/fixtures/README.md` for how the fixtures were produced and what
//! they do and do not establish.

use firehose_protos::EthBlock as Block;
use prost::Message;

/// Mainnet block 25,634,473 — post-Pectra, and one of the rarer blocks that
/// carries all five transaction types at once: 18 legacy, 1 EIP-2930,
/// 99 EIP-1559, 1 EIP-4844 and 3 EIP-7702.
const MAINNET_PECTRA: &[u8] = include_bytes!("fixtures/mainnet_pectra_25634473.binpb");

const MAINNET_PECTRA_NUMBER: u64 = 25_634_473;

/// Transaction type ids as they appear on `TransactionTrace.type`.
const TRX_TYPE_LEGACY: i32 = 0;
const TRX_TYPE_ACCESS_LIST: i32 = 1;
const TRX_TYPE_DYNAMIC_FEE: i32 = 2;
const TRX_TYPE_BLOB: i32 = 3;
const TRX_TYPE_SET_CODE: i32 = 4;

fn mainnet_pectra_block() -> Block {
    Block::decode(MAINNET_PECTRA).expect("fixture decodes as sf.ethereum.type.v2.Block")
}

fn count_of_type(block: &Block, tx_type: i32) -> usize {
    block
        .transaction_traces
        .iter()
        .filter(|trace| trace.r#type == tx_type)
        .count()
}

/// Guards the fixture itself: if a future re-capture silently dropped the
/// type-4 transactions, the verification tests below would still pass while no
/// longer exercising EIP-7702 at all.
#[test]
fn pectra_fixture_contains_every_transaction_type() {
    let block = mainnet_pectra_block();

    assert_eq!(block.number, MAINNET_PECTRA_NUMBER);
    assert_eq!(block.transaction_traces.len(), 122);
    assert_eq!(count_of_type(&block, TRX_TYPE_LEGACY), 18);
    assert_eq!(count_of_type(&block, TRX_TYPE_ACCESS_LIST), 1);
    assert_eq!(count_of_type(&block, TRX_TYPE_DYNAMIC_FEE), 99);
    assert_eq!(count_of_type(&block, TRX_TYPE_BLOB), 1);
    assert_eq!(count_of_type(&block, TRX_TYPE_SET_CODE), 3);
}

/// At least one type-4 transaction must carry a non-empty authorization list,
/// otherwise the authorization reconstruction path is never entered.
#[test]
fn pectra_fixture_carries_set_code_authorizations() {
    let block = mainnet_pectra_block();

    let authorizations: usize = block
        .transaction_traces
        .iter()
        .filter(|trace| trace.r#type == TRX_TYPE_SET_CODE)
        .map(|trace| trace.set_code_authorizations.len())
        .sum();

    assert!(
        authorizations > 0,
        "fixture has no set-code authorizations to reconstruct"
    );
}

/// Rebuilding the transactions trie from the traces must reproduce the
/// `transactionsRoot` the chain recorded. Before EIP-7702 support this failed
/// with `TxTypeConversion`, because `Type::try_from(4)` had no variant to
/// resolve to.
#[test]
fn pectra_mainnet_transaction_root_is_verified() {
    assert!(mainnet_pectra_block().transaction_root_is_verified());
}

/// Same for the receipts trie: a type-4 receipt is RLP-encoded with a `0x04`
/// type prefix, which the encoder could never emit while the conversion failed
/// upstream of it.
#[test]
fn pectra_mainnet_receipt_root_is_verified() {
    assert!(mainnet_pectra_block().receipt_root_is_verified());
}

/// EIP-7685 put `requests_hash` in the header's RLP preimage. The field was
/// absent from the vendored proto and hardcoded to `None`, so this check failed
/// for every post-Pectra block regardless of its transactions.
#[test]
fn pectra_mainnet_block_hash_is_verified() {
    assert!(mainnet_pectra_block().block_hash_is_verified());
}
