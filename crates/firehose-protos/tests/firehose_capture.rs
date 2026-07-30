// SPDX-FileCopyrightText: 2024- Semiotic AI, Inc.
// SPDX-License-Identifier: Apache-2.0

//! Verification against a block captured from a real Firehose endpoint.
//!
//! The committed fixtures in `tests/fixtures/` are assembled from JSON-RPC (see
//! `tests/fixtures/README.md`), which makes them authoritative about whole-block
//! reconstruction but not about Firehose's own byte-level encoding of `v`, `r`,
//! `s` and the `BigInt` fields — the capture script picks those encodings, so a
//! test using it cannot also prove them. Those encodings are documented from the
//! upstream producer source, and this file checks them end to end against data
//! an actual Firehose produced.
//!
//! The tests are `#[ignore]`-gated because this repository ships no endpoint.
//! To run them, capture a single block as a prost-encoded
//! `sf.ethereum.type.v2.Block` and point the environment at it:
//!
//! ```sh
//! VEEMON_FIREHOSE_BLOCK=/path/to/block.binpb \
//! VEEMON_FIREHOSE_BLOCK_NUMBER=25634473 \
//!   cargo test -p firehose-protos --all-features --test firehose_capture -- --ignored
//! ```
//!
//! Use a block with at least one legacy EIP-155 transaction. On a non-mainnet
//! chain that is the case that pins down `v` byte order, since a multi-byte `v`
//! is the only one whose interpretation differs between orderings.

use firehose_protos::EthBlock as Block;
use prost::Message;

const BLOCK_PATH_VAR: &str = "VEEMON_FIREHOSE_BLOCK";
const BLOCK_NUMBER_VAR: &str = "VEEMON_FIREHOSE_BLOCK_NUMBER";

fn captured_block() -> Block {
    let path = std::env::var(BLOCK_PATH_VAR).unwrap_or_else(|_| {
        panic!("set {BLOCK_PATH_VAR} to a prost-encoded sf.ethereum.type.v2.Block captured from a Firehose endpoint")
    });
    let bytes = std::fs::read(&path).unwrap_or_else(|e| panic!("reading {path}: {e}"));
    let block = Block::decode(bytes.as_slice())
        .unwrap_or_else(|e| panic!("{path} does not decode as sf.ethereum.type.v2.Block: {e}"));

    if let Ok(expected) = std::env::var(BLOCK_NUMBER_VAR) {
        let expected: u64 = expected
            .parse()
            .unwrap_or_else(|e| panic!("{BLOCK_NUMBER_VAR} is not a number: {e}"));
        assert_eq!(
            block.number, expected,
            "captured block is not the one named by {BLOCK_NUMBER_VAR}"
        );
    }

    block
}

/// Reproducing the transactions root from a real capture exercises the full
/// signature path. A wrong byte order for `v`, `r` or `s` yields a different
/// signature, hence a different transaction encoding, hence a different root.
#[test]
#[ignore = "requires a Firehose endpoint capture; see module docs"]
fn captured_block_transaction_root_is_verified() {
    assert!(captured_block().transaction_root_is_verified());
}

#[test]
#[ignore = "requires a Firehose endpoint capture; see module docs"]
fn captured_block_receipt_root_is_verified() {
    assert!(captured_block().receipt_root_is_verified());
}

#[test]
#[ignore = "requires a Firehose endpoint capture; see module docs"]
fn captured_block_hash_is_verified() {
    assert!(captured_block().block_hash_is_verified());
}

/// Records what the capture actually covered, so a run that proves less than
/// intended says so rather than passing quietly.
#[test]
#[ignore = "requires a Firehose endpoint capture; see module docs"]
fn captured_block_reports_transaction_type_coverage() {
    let block = captured_block();

    let mut legacy = 0;
    let mut multi_byte_v = 0;
    let mut short_scalars = 0;
    for trace in &block.transaction_traces {
        if trace.r#type == 0 {
            legacy += 1;
        }
        if trace.v.len() > 1 {
            multi_byte_v += 1;
        }
        if trace.r.len() < 32 || trace.s.len() < 32 {
            short_scalars += 1;
        }
    }

    println!(
        "block {} — {} transactions, {legacy} legacy, {multi_byte_v} with multi-byte v, \
         {short_scalars} with a signature scalar under 32 bytes",
        block.number,
        block.transaction_traces.len()
    );

    assert!(
        legacy > 0,
        "capture has no legacy transactions, so it does not exercise EIP-155 v parsing"
    );
}
