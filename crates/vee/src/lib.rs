// SPDX-FileCopyrightText: 2024- Semiotic AI, Inc.
// SPDX-License-Identifier: Apache-2.0

#![deny(missing_docs)]
// Both worked examples in the README import the firehose-gated re-exports
// (`read_blocks_from_reader`, `AnyBlock`, `Compression`), so they only compile
// as doctests when that feature is on. Including the README unconditionally
// made a default-feature `cargo test` fail on documentation it cannot build.
#![cfg_attr(feature = "firehose", doc = include_str!("../README.md"))]
#![cfg_attr(
    not(feature = "firehose"),
    doc = "Verifiable Extraction for Blockchain data.

This crate exposes the interfaces from other crates in veemon. Enable the
`firehose` feature for the Firehose flat-file reader and for the worked
examples in this crate's README."
)]

// 🚀✨ Main Re-exports ✨🚀

#[cfg(feature = "firehose")]
#[doc(inline)]
pub use firehose_protos as protos;

#[cfg(feature = "firehose")]
#[doc(inline)]
pub use flat_files_decoder as decoder;

#[doc(inline)]
pub use era_validation;

// deprecated: for backward compatibility, re-export header_accumulator
// users should migrate to era-validation crate
#[doc(inline)]
#[allow(deprecated)]
pub use header_accumulator as accumulator;

// convenience re-exports from era-validation
pub use era_validation::ethereum::{
    generate_inclusion_proof, generate_inclusion_proofs, verify_inclusion_proof,
    verify_inclusion_proofs, Epoch, ExtHeaderRecord, HeaderWithProof, InclusionProof,
};
pub use era_validation::EraValidationContext;

// deprecated re-exports for backward compatibility
#[allow(deprecated)]
pub use accumulator::*;

pub use arbitrum_ve::*;

#[cfg(feature = "firehose")]
pub use decoder::*;

#[cfg(feature = "firehose")]
pub use protos::*;
