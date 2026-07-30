// SPDX-FileCopyrightText: 2024- Semiotic AI, Inc.
// SPDX-License-Identifier: Apache-2.0

//! Per-network consensus-layer parameters.
//!
//! Only the fork epochs differ between the networks handled here; all three run
//! the mainnet preset, so `MainnetEthSpec` stays correct for each and only the
//! values below need to vary.

use crate::constants::{CAPELLA_FORK_EPOCH, SLOTS_PER_EPOCH};

/// Number of slots in an era, matching the `.era` file layout.
pub const SLOTS_PER_ERA: u64 = 8192;

/// Consensus-layer parameters for a single network.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BeaconConfig {
    /// Epoch at which Capella activated. Zero for networks that have been
    /// post-Capella since genesis.
    pub capella_fork_epoch: u64,
}

impl BeaconConfig {
    /// Ethereum mainnet: Capella at epoch 194,048.
    pub const fn mainnet() -> Self {
        Self {
            capella_fork_epoch: CAPELLA_FORK_EPOCH,
        }
    }

    /// Sepolia: Capella at epoch 56,832.
    pub const fn sepolia() -> Self {
        Self {
            capella_fork_epoch: 56_832,
        }
    }

    /// Hoodi: post-Capella from genesis.
    pub const fn hoodi() -> Self {
        Self {
            capella_fork_epoch: 0,
        }
    }

    /// The first era that historical summaries cover on this network.
    ///
    /// Eras and epochs are different units, and conflating them is the bug this
    /// exists to prevent: an era is 8192 slots while an epoch is 32, so mainnet's
    /// Capella epoch of 194,048 corresponds to era 758, not to era 194,048.
    pub const fn first_post_capella_era(&self) -> u64 {
        self.capella_fork_epoch * SLOTS_PER_EPOCH / SLOTS_PER_ERA
    }
}

impl Default for BeaconConfig {
    /// Mainnet, matching the behaviour of the no-argument entry points.
    fn default() -> Self {
        Self::mainnet()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Values checked against the official network metadata:
    // github.com/eth-clients/{mainnet,sepolia,hoodi}, metadata/config.yaml.
    #[test]
    fn presets_match_published_fork_epochs() {
        assert_eq!(BeaconConfig::mainnet().capella_fork_epoch, 194_048);
        assert_eq!(BeaconConfig::sepolia().capella_fork_epoch, 56_832);
        assert_eq!(BeaconConfig::hoodi().capella_fork_epoch, 0);
    }

    #[test]
    fn first_post_capella_era_converts_epochs_to_eras() {
        // 194,048 epochs * 32 slots = slot 6,209,536; / 8192 = era 758.
        assert_eq!(BeaconConfig::mainnet().first_post_capella_era(), 758);
        // 56,832 * 32 / 8192 = 222.
        assert_eq!(BeaconConfig::sepolia().first_post_capella_era(), 222);
        assert_eq!(BeaconConfig::hoodi().first_post_capella_era(), 0);
    }

    /// The distinction that matters: an era number is nowhere near the epoch
    /// number of the same fork, so comparing one against the other rejects
    /// every real input.
    #[test]
    fn era_and_epoch_numbers_are_not_interchangeable() {
        let cfg = BeaconConfig::mainnet();

        assert_ne!(cfg.first_post_capella_era(), cfg.capella_fork_epoch);
        assert!(cfg.first_post_capella_era() < cfg.capella_fork_epoch);
    }

    #[test]
    fn default_is_mainnet() {
        assert_eq!(BeaconConfig::default(), BeaconConfig::mainnet());
    }
}
