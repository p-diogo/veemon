// SPDX-FileCopyrightText: 2024- Semiotic AI, Inc.
// SPDX-License-Identifier: Apache-2.0

#![deny(missing_docs)]
#![doc = include_str!("../README.md")]

mod error;
mod ethereum_v2;
mod solana;

mod bstream {
    pub mod v1 {
        tonic::include_proto!("sf.bstream.v1");
    }
}

pub use bstream::v1::Block as BstreamBlock;
pub use error::ProtosError;
pub use ethereum_v2::{
    chain_config::ChainConfig,
    eth_block::FullReceipt,
    transaction::{envelope_from_trace, signature_from_trace, transaction_from_trace},
    BigInt, Block as EthBlock, BlockHeader, Uint64NestedArray,
};
pub use prost_wkt_types::Timestamp;
pub use solana::Block as SolBlock;
