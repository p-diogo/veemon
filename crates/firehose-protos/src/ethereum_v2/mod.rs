// SPDX-FileCopyrightText: 2024- Semiotic AI, Inc.
// SPDX-License-Identifier: Apache-2.0

//! Firehose Ethereum-related data structures and operations.
//! See the protobuffer definitions section of the README for more information.
//!

// The generated code below inherits its doc comments verbatim from the vendored
// upstream .proto, whose "Known Issues" lists trip this lint. The comments are
// not ours to reformat.
#![allow(clippy::doc_lazy_continuation)]

pub mod access;
pub mod chain_config;
pub mod eth_block;
pub mod log;
pub mod transaction;

tonic::include_proto!("sf.ethereum.r#type.v2");
