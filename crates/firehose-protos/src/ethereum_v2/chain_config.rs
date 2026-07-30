// SPDX-FileCopyrightText: 2024- Semiotic AI, Inc.
// SPDX-License-Identifier: Apache-2.0

//! Per-network execution-layer parameters.
//!
//! Block verification is not chain-agnostic. Two things differ per network and
//! both change the bytes that are hashed:
//!
//! - **Chain id.** It is part of the signed payload of every typed transaction
//!   and of every EIP-155 legacy transaction, so reconstructing a transaction
//!   with the wrong chain id yields the wrong transaction root.
//! - **Byzantium activation.** Receipts are RLP-encoded one way before
//!   Byzantium (with a post-state root) and another way from Byzantium on (with
//!   a status flag), so the wrong activation height yields the wrong receipts
//!   root. Networks launched after the fork are Byzantium from genesis.

use alloy_primitives::ChainId;

/// Execution-layer parameters for a single network.
///
/// Construct one with [`ChainConfig::mainnet`], [`ChainConfig::sepolia`] or
/// [`ChainConfig::hoodi`], or build one directly for a network without a preset.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ChainConfig {
    /// EIP-155 chain id.
    pub chain_id: ChainId,
    /// Block at which Byzantium activated, or `None` when the network has been
    /// Byzantium since genesis.
    pub byzantium_activation_block: Option<u64>,
}

impl ChainConfig {
    /// Ethereum mainnet: chain id 1, Byzantium at block 4,370,000.
    pub const fn mainnet() -> Self {
        Self {
            chain_id: 1,
            byzantium_activation_block: Some(4_370_000),
        }
    }

    /// Sepolia: chain id 11155111, Byzantium from genesis.
    pub const fn sepolia() -> Self {
        Self {
            chain_id: 11_155_111,
            byzantium_activation_block: None,
        }
    }

    /// Hoodi: chain id 560048, Byzantium from genesis.
    pub const fn hoodi() -> Self {
        Self {
            chain_id: 560_048,
            byzantium_activation_block: None,
        }
    }

    /// Whether `block_number` predates Byzantium on this network, and so needs
    /// the pre-Byzantium receipt encoding.
    pub const fn is_pre_byzantium(&self, block_number: u64) -> bool {
        match self.byzantium_activation_block {
            Some(activation) => block_number < activation,
            None => false,
        }
    }
}

impl Default for ChainConfig {
    /// Mainnet, matching the behaviour of the no-argument verification methods.
    fn default() -> Self {
        Self::mainnet()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Values checked against the official network metadata:
    // github.com/eth-clients/{mainnet,sepolia,hoodi}.
    #[test]
    fn presets_match_published_network_parameters() {
        assert_eq!(ChainConfig::mainnet().chain_id, 1);
        assert_eq!(ChainConfig::sepolia().chain_id, 11_155_111);
        assert_eq!(ChainConfig::hoodi().chain_id, 560_048);

        assert_eq!(
            ChainConfig::mainnet().byzantium_activation_block,
            Some(4_370_000)
        );
        // Both testnets set byzantiumBlock to 0 in their execution genesis.
        assert_eq!(ChainConfig::sepolia().byzantium_activation_block, None);
        assert_eq!(ChainConfig::hoodi().byzantium_activation_block, None);
    }

    #[test]
    fn mainnet_byzantium_boundary() {
        let cfg = ChainConfig::mainnet();

        assert!(cfg.is_pre_byzantium(4_369_999));
        assert!(!cfg.is_pre_byzantium(4_370_000));
        assert!(!cfg.is_pre_byzantium(4_370_001));
        assert!(cfg.is_pre_byzantium(0));
    }

    #[test]
    fn networks_without_an_activation_block_are_never_pre_byzantium() {
        // Hoodi's genesis is below mainnet's activation height, which is exactly
        // the case a hardcoded constant gets wrong.
        for cfg in [ChainConfig::sepolia(), ChainConfig::hoodi()] {
            assert!(!cfg.is_pre_byzantium(0));
            assert!(!cfg.is_pre_byzantium(1_000_000));
            assert!(!cfg.is_pre_byzantium(4_369_999));
        }
    }

    #[test]
    fn default_is_mainnet() {
        assert_eq!(ChainConfig::default(), ChainConfig::mainnet());
    }
}
