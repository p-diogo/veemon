// SPDX-FileCopyrightText: 2024- Semiotic AI, Inc.
// SPDX-License-Identifier: Apache-2.0

use crate::{
    error::{EthereumPosEraError, EthereumPostCapellaError},
    ethereum::{common::*, types::MAX_EPOCH_SIZE},
    traits::EraValidationContext,
    types::{EraNumber, SlotNumber},
};
use alloy_primitives::FixedBytes;
use merkle_proof::MerkleTree;
use primitive_types::H256;
use types::{BeaconBlock, MainnetEthSpec};
use validation::BeaconConfig;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EthereumBlockSummaryRoots(pub Vec<H256>);

/// a validator for ethereum post-capella blocks. it uses the block summary roots from historical summaries for validation. the
/// validator consumes an era of beacon blocks and the corresponding execution blocks. it checks
/// that the execution block hashes match the execution payloads in the beacon blocks and that the
/// that the tree hash root of the beacon blocks matches the historical summary block summary root for the era.
pub struct EthereumPostCapellaValidator {
    pub historical_summaries: EthereumBlockSummaryRoots,
    beacon_config: BeaconConfig,
}

impl EthereumPostCapellaValidator {
    /// creates a new ethereum post-capella validator for ethereum mainnet.
    pub fn new(historical_summaries: EthereumBlockSummaryRoots) -> Self {
        Self::with_config(historical_summaries, BeaconConfig::mainnet())
    }

    /// creates a new ethereum post-capella validator for the network described
    /// by `beacon_config`, which fixes the era the historical summaries start at.
    pub fn with_config(
        historical_summaries: EthereumBlockSummaryRoots,
        beacon_config: BeaconConfig,
    ) -> Self {
        Self {
            historical_summaries,
            beacon_config,
        }
    }

    /// the network parameters this validator was built with.
    pub fn beacon_config(&self) -> &BeaconConfig {
        &self.beacon_config
    }

    /// validates the era using the post-capella historical summaries.
    ///
    /// input: (execution_block_hashes, beacon_blocks). execution_block_hashes is a vector of
    /// optional execution block hashes, it is optional because not all beacon blocks have an
    /// execution payload. beacon_blocks is a vector of beacon blocks for the era. it is expected
    /// that the execution_block_hash correspond one-to-one with the beacon_blocks.
    pub fn validate_era(
        &self,
        input: (Vec<Option<H256>>, Vec<BeaconBlock<MainnetEthSpec>>),
    ) -> Result<(), EthereumPostCapellaError> {
        self.historical_summaries
            .validate_era_with(input, &self.beacon_config)
    }
}

impl EraValidationContext for EthereumBlockSummaryRoots {
    type EraInput = (Vec<Option<H256>>, Vec<BeaconBlock<MainnetEthSpec>>);
    type Error = EthereumPostCapellaError;

    /// validates the era against ethereum mainnet. use
    /// [`EthereumBlockSummaryRoots::validate_era_with`] for any other network.
    fn validate_era(&self, input: Self::EraInput) -> Result<(), Self::Error> {
        self.validate_era_with(input, &BeaconConfig::mainnet())
    }
}

impl EthereumBlockSummaryRoots {
    /// validates the era against the network described by `beacon_config`.
    pub fn validate_era_with(
        &self,
        input: (Vec<Option<H256>>, Vec<BeaconBlock<MainnetEthSpec>>),
        beacon_config: &BeaconConfig,
    ) -> Result<(), EthereumPostCapellaError> {
        let exec_hashes = input.0;
        let blocks = input.1;

        if blocks.len() != exec_hashes.len() {
            return Err(EthereumPosEraError::MismatchedBlockCount.into());
        }

        for (block, expected_exec_hash) in blocks.iter().zip(exec_hashes.iter()) {
            // Check that the execution block hash matches the expected hash from the beacon block
            // execution payload, if there is one.
            match get_execution_payload_block_hash(block) {
                Some(execution_block_hash) => {
                    // Compare the block hash from the execution payload to the provided hash.
                    let actual_hash = Some(execution_block_hash);
                    if Some(actual_hash) != Some(*expected_exec_hash) {
                        return Err(EthereumPosEraError::ExecutionBlockHashMismatch {
                            expected: *expected_exec_hash,
                            actual: actual_hash,
                        }
                        .into());
                    }
                }
                None => {
                    // If there's no execution payload, make sure no hash was provided.
                    if expected_exec_hash.is_some() {
                        return Err(EthereumPosEraError::ExecutionBlockHashMismatch {
                            expected: None,
                            actual: *expected_exec_hash,
                        }
                        .into());
                    }
                }
            }
        }

        // Get era number from the slot of the first block: era = slot / MAX_EPOCH_SIZE. Return an error if
        // not an even multiple of MAX_EPOCH_SIZE.
        let slot = SlotNumber(blocks[0].slot().into());
        let era: EraNumber = slot.into();
        if slot % MAX_EPOCH_SIZE as u64 != 0 {
            return Err(EthereumPosEraError::InvalidEraStart(slot).into());
        }

        // Calculate the beacon block roots for each beacon block in the era.
        let mut roots: Vec<FixedBytes<32>> = Vec::new();
        for block in &blocks {
            let root = compute_tree_hash_root(block);
            roots.push(root.0.into());
        }

        // Calculate the tree hash root of the beacon block roots and compare against the
        // historical_summary.block_summary_root for the era.
        let beacon_block_roots_tree_hash_root = MerkleTree::create(roots.as_slice(), 13).hash();

        // Historical summaries are indexed from the first era Capella covers, so
        // that era's number is what gets subtracted — not the Capella fork
        // epoch. Eras and epochs are different units: an era is 8192 slots, an
        // epoch is 32, so mainnet's fork epoch of 194,048 is era 758. Comparing
        // an era number against an epoch number rejected every real input,
        // because every post-Capella era so far is far below 194,048.
        let true_root = {
            let era: u64 = era.into();
            let first_era = beacon_config.first_post_capella_era();

            if era < first_era {
                return Err(EthereumPosEraError::PreCapellaEra {
                    era: EraNumber(era),
                    first_post_capella_era: EraNumber(first_era),
                }
                .into());
            }

            let era_idx = (era - first_era) as usize;
            if era_idx >= self.0.len() {
                return Err(EthereumPosEraError::EraOutOfBounds {
                    era: EraNumber(era),
                    max_era: EraNumber(first_era + self.0.len() as u64 - 1),
                }
                .into());
            }
            self.0[era_idx]
        };

        if beacon_block_roots_tree_hash_root != FixedBytes::<32>::from(true_root.0) {
            return Err(EthereumPosEraError::InvalidBlockSummaryRoot {
                era,
                expected: true_root,
                actual: beacon_block_roots_tree_hash_root.0.into(),
            }
            .into());
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::EthereumPosEraError;
    use types::{BeaconBlockBase, EmptyBlock, EthSpec, Slot};

    /// Mainnet's first post-Capella era. Capella activated at epoch 194,048,
    /// which is slot 194,048 * 32 = 6,209,536, which is era 6,209,536 / 8192.
    const MAINNET_FIRST_ERA: u64 = 758;

    fn base_block_at(slot: u64) -> BeaconBlock<MainnetEthSpec> {
        let spec = MainnetEthSpec::default_spec();
        let mut block = BeaconBlockBase::<MainnetEthSpec>::empty(&spec);
        block.slot = Slot::new(slot);
        BeaconBlock::Base(block)
    }

    /// Two blocks starting at `era`'s first slot, with no execution payloads.
    fn blocks_for_era(era: u64) -> Vec<BeaconBlock<MainnetEthSpec>> {
        let start = era * MAX_EPOCH_SIZE as u64;
        vec![base_block_at(start), base_block_at(start + 1)]
    }

    /// The block-summary root the validator will compute for `blocks`.
    ///
    /// This mirrors the implementation, so it does not independently check the
    /// Merkle arithmetic — these tests are about which summary index an era maps
    /// to. The arithmetic is checked against real beacon data by
    /// `validates_a_real_mainnet_era`, which is `#[ignore]`-gated.
    fn summary_root_of(blocks: &[BeaconBlock<MainnetEthSpec>]) -> H256 {
        let roots: Vec<FixedBytes<32>> = blocks
            .iter()
            .map(|block| compute_tree_hash_root(block).0.into())
            .collect();
        MerkleTree::create(&roots, 13).hash().0.into()
    }

    /// Summaries covering `count` eras from the first post-Capella era, with the
    /// root for `era` placed at the index the validator should look up.
    fn summaries_with(era: u64, blocks: &[BeaconBlock<MainnetEthSpec>], count: usize) -> Vec<H256> {
        let mut summaries = vec![H256::repeat_byte(0xff); count];
        let index = (era - MAINNET_FIRST_ERA) as usize;
        summaries[index] = summary_root_of(blocks);
        summaries
    }

    fn validate(
        summaries: Vec<H256>,
        exec_hashes: Vec<Option<H256>>,
        blocks: Vec<BeaconBlock<MainnetEthSpec>>,
    ) -> Result<(), EthereumPostCapellaError> {
        EthereumPostCapellaValidator::new(EthereumBlockSummaryRoots(summaries))
            .validate_era((exec_hashes, blocks))
    }

    /// The bug this crate shipped with: the era number was compared against the
    /// Capella *fork epoch*, so era 758 — the very first post-Capella era —
    /// looked like it predated Capella, and every real input was rejected.
    #[test]
    fn first_post_capella_era_maps_to_the_first_summary() {
        let blocks = blocks_for_era(MAINNET_FIRST_ERA);
        let summaries = summaries_with(MAINNET_FIRST_ERA, &blocks, 4);

        validate(summaries, vec![None, None], blocks).unwrap();
    }

    #[test]
    fn later_eras_map_to_later_summaries() {
        let era = MAINNET_FIRST_ERA + 3;
        let blocks = blocks_for_era(era);
        let summaries = summaries_with(era, &blocks, 4);

        validate(summaries, vec![None, None], blocks).unwrap();
    }

    #[test]
    fn era_before_capella_is_rejected_as_pre_capella() {
        let era = MAINNET_FIRST_ERA - 1;
        let blocks = blocks_for_era(era);

        let error = validate(vec![H256::zero(); 4], vec![None, None], blocks).unwrap_err();

        assert!(matches!(
            error,
            EthereumPostCapellaError::Common(EthereumPosEraError::PreCapellaEra {
                era: EraNumber(757),
                first_post_capella_era: EraNumber(758),
            })
        ));
    }

    #[test]
    fn era_past_the_summaries_is_out_of_bounds() {
        let summaries_len = 4;
        let era = MAINNET_FIRST_ERA + summaries_len as u64;
        let blocks = blocks_for_era(era);

        let error =
            validate(vec![H256::zero(); summaries_len], vec![None, None], blocks).unwrap_err();

        match error {
            EthereumPostCapellaError::Common(EthereumPosEraError::EraOutOfBounds {
                era,
                max_era,
            }) => {
                assert_eq!(era, EraNumber(MAINNET_FIRST_ERA + 4));
                assert_eq!(max_era, EraNumber(MAINNET_FIRST_ERA + 3));
            }
            other => panic!("expected EraOutOfBounds, got {other:?}"),
        }
    }

    /// An era must start on a multiple of 8192 slots. This is a different
    /// failure from `PreCapellaEra`, which is why it needed its own variant.
    #[test]
    fn misaligned_start_slot_is_rejected() {
        let start = MAINNET_FIRST_ERA * MAX_EPOCH_SIZE as u64;
        let blocks = vec![base_block_at(start + 1), base_block_at(start + 2)];

        let error = validate(vec![H256::zero(); 4], vec![None, None], blocks).unwrap_err();

        assert!(matches!(
            error,
            EthereumPostCapellaError::Common(EthereumPosEraError::InvalidEraStart(_))
        ));
    }

    #[test]
    fn mismatched_block_count_is_rejected() {
        let blocks = blocks_for_era(MAINNET_FIRST_ERA);

        let error = validate(vec![H256::zero(); 4], vec![None], blocks).unwrap_err();

        assert!(matches!(
            error,
            EthereumPostCapellaError::Common(EthereumPosEraError::MismatchedBlockCount)
        ));
    }

    /// A pre-Bellatrix block has no execution payload, so claiming an execution
    /// block hash for it must fail rather than be ignored.
    #[test]
    fn unexpected_execution_block_hash_is_rejected() {
        let blocks = blocks_for_era(MAINNET_FIRST_ERA);
        let summaries = summaries_with(MAINNET_FIRST_ERA, &blocks, 4);

        let error =
            validate(summaries, vec![Some(H256::repeat_byte(0xaa)), None], blocks).unwrap_err();

        assert!(matches!(
            error,
            EthereumPostCapellaError::Common(
                EthereumPosEraError::ExecutionBlockHashMismatch { .. }
            )
        ));
    }

    /// The tamper case: correct era, correct index, wrong summary root.
    #[test]
    fn altered_summary_root_is_rejected() {
        let blocks = blocks_for_era(MAINNET_FIRST_ERA);
        let mut summaries = summaries_with(MAINNET_FIRST_ERA, &blocks, 4);
        summaries[0] = H256::repeat_byte(0x01);

        let error = validate(summaries, vec![None, None], blocks).unwrap_err();

        assert!(matches!(
            error,
            EthereumPostCapellaError::Common(EthereumPosEraError::InvalidBlockSummaryRoot { .. })
        ));
    }

    /// Changing any block changes the computed root, so an era whose contents
    /// were altered no longer matches its summary.
    #[test]
    fn altered_block_set_is_rejected() {
        let blocks = blocks_for_era(MAINNET_FIRST_ERA);
        let summaries = summaries_with(MAINNET_FIRST_ERA, &blocks, 4);

        let start = MAINNET_FIRST_ERA * MAX_EPOCH_SIZE as u64;
        let tampered = vec![base_block_at(start), base_block_at(start + 99)];

        let error = validate(summaries, vec![None, None], tampered).unwrap_err();

        assert!(matches!(
            error,
            EthereumPostCapellaError::Common(EthereumPosEraError::InvalidBlockSummaryRoot { .. })
        ));
    }

    /// Validates one real post-Capella mainnet era end to end.
    ///
    /// The unit tests above pin down which summary index an era maps to, which
    /// is the shipped bug. They deliberately compute the expected summary root
    /// the same way the implementation does, so they say nothing about whether
    /// that root is the one the beacon chain actually published. Only real data
    /// answers that, and this repository ships none.
    ///
    /// **This test has not been run against real data.** It is written to be
    /// run once an era is available. Treat a failure as a finding about the
    /// implementation or about how the inputs must be assembled, not as a flaky
    /// test — in particular, `HistoricalSummary.block_summary_root` is the tree
    /// hash of the era's full 8192-entry block-root vector, in which a skipped
    /// slot repeats the previous block's root, and the crate offers no helper
    /// that builds that vector from a set of blocks.
    ///
    /// To run it, capture an era's blocks as SSZ, one file per slot named
    /// `{slot}.ssz`, and the network's historical summaries as concatenated
    /// 32-byte roots:
    ///
    /// ```sh
    /// # per slot, from any beacon API
    /// curl -H 'Accept: application/octet-stream' \
    ///   "$BEACON/eth/v2/beacon/blocks/$SLOT" -o "$DIR/$SLOT.ssz"
    ///
    /// VEEMON_ERA=758 \
    /// VEEMON_ERA_BLOCKS_DIR=$DIR \
    /// VEEMON_HISTORICAL_SUMMARIES=$DIR/summaries.bin \
    ///   cargo test -p era-validation --all-features -- --ignored
    /// ```
    #[test]
    #[ignore = "requires a captured post-Capella era; see the doc comment"]
    fn validates_a_real_mainnet_era() {
        let era: u64 = std::env::var("VEEMON_ERA")
            .expect("set VEEMON_ERA")
            .parse()
            .expect("VEEMON_ERA must be a number");
        let dir = std::env::var("VEEMON_ERA_BLOCKS_DIR").expect("set VEEMON_ERA_BLOCKS_DIR");
        let summaries_path =
            std::env::var("VEEMON_HISTORICAL_SUMMARIES").expect("set VEEMON_HISTORICAL_SUMMARIES");

        let spec = MainnetEthSpec::default_spec();
        let start = era * MAX_EPOCH_SIZE as u64;

        let mut blocks = Vec::new();
        let mut exec_hashes = Vec::new();
        for slot in start..start + MAX_EPOCH_SIZE as u64 {
            let path = format!("{dir}/{slot}.ssz");
            // A missing file is a skipped slot, which is normal.
            let Ok(bytes) = std::fs::read(&path) else {
                continue;
            };
            let block = BeaconBlock::<MainnetEthSpec>::from_ssz_bytes(&bytes, &spec)
                .unwrap_or_else(|e| panic!("{path} is not a valid BeaconBlock: {e:?}"));
            exec_hashes.push(get_execution_payload_block_hash(&block));
            blocks.push(block);
        }
        assert!(!blocks.is_empty(), "no blocks found under {dir}");

        let summary_bytes = std::fs::read(&summaries_path)
            .unwrap_or_else(|e| panic!("reading {summaries_path}: {e}"));
        assert_eq!(
            summary_bytes.len() % 32,
            0,
            "historical summaries must be a whole number of 32-byte roots"
        );
        let summaries: Vec<H256> = summary_bytes
            .chunks_exact(32)
            .map(H256::from_slice)
            .collect();

        println!(
            "era {era}: {} blocks, {} historical summaries",
            blocks.len(),
            summaries.len()
        );

        EthereumPostCapellaValidator::new(EthereumBlockSummaryRoots(summaries))
            .validate_era((exec_hashes, blocks))
            .expect("real era should validate");
    }

    /// Sepolia's summaries start at era 222, not mainnet's 758, so the same era
    /// number indexes a different summary depending on the network.
    #[test]
    fn era_index_follows_the_network_config() {
        let sepolia = BeaconConfig::sepolia();
        assert_eq!(sepolia.first_post_capella_era(), 222);

        let blocks = blocks_for_era(222);
        let mut summaries = vec![H256::repeat_byte(0xff); 4];
        summaries[0] = summary_root_of(&blocks);

        EthereumPostCapellaValidator::with_config(
            EthereumBlockSummaryRoots(summaries.clone()),
            sepolia,
        )
        .validate_era((vec![None, None], blocks.clone()))
        .unwrap();

        // The same era on mainnet predates Capella entirely.
        let error = EthereumPostCapellaValidator::new(EthereumBlockSummaryRoots(summaries))
            .validate_era((vec![None, None], blocks))
            .unwrap_err();

        assert!(matches!(
            error,
            EthereumPostCapellaError::Common(EthereumPosEraError::PreCapellaEra { .. })
        ));
    }
}
