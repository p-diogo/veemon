#![allow(deprecated)]
// SPDX-FileCopyrightText: 2024- Semiotic AI, Inc.
// SPDX-License-Identifier: Apache-2.0

use std::fmt::Display;

use alloy_consensus::{
    EthereumTxEnvelope, Signed, TxEip1559, TxEip2930, TxEip4844, TxEip7702, TxLegacy,
};
use alloy_eip2930::{AccessList, AccessListItem};
use alloy_eip7702::{Authorization, SignedAuthorization};
use alloy_primitives::{
    hex, Address, Bytes, ChainId, FixedBytes, Signature, TxKind, Uint, B256, U128, U256,
};
use reth_primitives::{Transaction, TxType};
use tracing::debug;

use crate::error::ProtosError;

use super::{
    chain_config::ChainConfig, transaction_trace::Type, BigInt, CallType, SetCodeAuthorization,
    TransactionReceipt, TransactionTrace,
};

impl From<Type> for TxType {
    fn from(tx_type: Type) -> Self {
        use TxType::*;
        use Type::*;

        match tx_type {
            TrxTypeLegacy => Legacy,
            TrxTypeAccessList => Eip2930,
            TrxTypeDynamicFee => Eip1559,
            TrxTypeBlob => Eip4844,
            TrxTypeSetCode => Eip7702,
            TrxTypeArbitrumDeposit => unimplemented!(),
            TrxTypeArbitrumUnsigned => unimplemented!(),
            TrxTypeArbitrumContract => unimplemented!(),
            TrxTypeArbitrumRetry => unimplemented!(),
            TrxTypeArbitrumSubmitRetryable => unimplemented!(),
            TrxTypeArbitrumInternal => unimplemented!(),
            TrxTypeArbitrumLegacy => unimplemented!(),
            TrxTypeOptimismDeposit => unimplemented!(),
            TrxTypePolygonStateSync => unimplemented!(),
        }
    }
}

impl TryFrom<&SetCodeAuthorization> for SignedAuthorization {
    type Error = ProtosError;

    /// Rebuilds the signed EIP-7702 authorization tuple that was included in the
    /// transaction's signing payload.
    ///
    /// Every authorization in the trace is reconstructed as listed, including
    /// entries whose [`SetCodeAuthorization::discarded`] flag is set: `discarded`
    /// and `authority` record what the chain did with the tuple during execution,
    /// while the transaction envelope commits to the raw signed list. Dropping
    /// discarded entries here would change the transaction hash.
    fn try_from(auth: &SetCodeAuthorization) -> Result<Self, Self::Error> {
        let chain_id = U256::try_from_be_slice(auth.chain_id.as_slice()).ok_or_else(|| {
            ProtosError::SetCodeAuthorizationInvalid(format!(
                "chain_id is not a valid 32-byte big-endian integer: {}",
                hex::encode(&auth.chain_id)
            ))
        })?;

        // Upstream notes that `address` was not populated on the chains where
        // EIP-7702 first activated (Holesky, Sepolia, BSC, Arbitrum Sepolia).
        // Without it the authorization tuple cannot be reconstructed, so refuse
        // rather than substituting a zero address that would silently produce a
        // wrong transaction root.
        if auth.address.len() != Address::len_bytes() {
            return Err(ProtosError::SetCodeAuthorizationInvalid(format!(
                "address must be {} bytes, got {}: {}",
                Address::len_bytes(),
                auth.address.len(),
                hex::encode(&auth.address)
            )));
        }
        let address = Address::from_slice(auth.address.as_slice());

        let r = ecdsa_component_to_u256(&auth.r, EcdsaComponent::R)?;
        let s = ecdsa_component_to_u256(&auth.s, EcdsaComponent::S)?;

        let y_parity = u8::try_from(auth.v).map_err(|_| {
            ProtosError::SetCodeAuthorizationInvalid(format!("v does not fit in a u8: {}", auth.v))
        })?;

        Ok(SignedAuthorization::new_unchecked(
            Authorization {
                chain_id,
                address,
                nonce: auth.nonce,
            },
            y_parity,
            r,
            s,
        ))
    }
}

/// Reads a big-endian ECDSA scalar that may be shorter than 32 bytes.
///
/// Firehose derives these from Go `big.Int` values, and both
/// `BigIntFromNative` and `BigIntFromEthUint256` strip leading zero bytes, so a
/// scalar below 2^248 arrives shorter than 32 bytes. Requiring exactly 32 would
/// reject otherwise valid signatures.
fn ecdsa_component_to_u256(bytes: &[u8], component: EcdsaComponent) -> Result<U256, ProtosError> {
    U256::try_from_be_slice(bytes).ok_or_else(|| {
        ProtosError::TraceSignatureInvalid(component.to_string(), hex::encode(bytes))
    })
}

/// What a transaction's `v` value says about its signature.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct SignatureV {
    /// The chain id `v` commits to, present only for EIP-155 legacy
    /// transactions. Typed transactions carry the chain id in their own field,
    /// and pre-EIP-155 transactions commit to none.
    chain_id: Option<ChainId>,
    odd_parity: bool,
}

/// Interprets an EIP-155 `v` against the network being read.
///
/// The three cases are disjoint:
///
/// - `0`/`1` — the y-parity of a typed (EIP-2718) transaction.
/// - `27`/`28` — a pre-EIP-155 legacy transaction, committing to no chain id.
/// - `>= 35` — an EIP-155 legacy transaction, where `v = chain_id * 2 + 35 + parity`.
///
/// The EIP-155 case is checked against `cfg`: a mismatch means the trace does
/// not belong to the network the caller named, and continuing would silently
/// produce a wrong transaction root rather than an error.
fn parse_v(v: u64, cfg: &ChainConfig) -> Result<SignatureV, ProtosError> {
    match v {
        0 | 1 => Ok(SignatureV {
            chain_id: None,
            odd_parity: v == 1,
        }),
        27 | 28 => Ok(SignatureV {
            chain_id: None,
            odd_parity: v == 28,
        }),
        v if v >= 35 => {
            let chain_id = (v - 35) / 2;
            if chain_id != cfg.chain_id {
                return Err(ProtosError::ChainIdMismatch {
                    expected: cfg.chain_id,
                    found: chain_id,
                });
            }
            Ok(SignatureV {
                chain_id: Some(chain_id),
                odd_parity: (v - 35) % 2 == 1,
            })
        }
        _ => Err(ProtosError::TraceSignatureInvalid(
            EcdsaComponent::V.to_string(),
            v.to_string(),
        )),
    }
}

impl TransactionTrace {
    /// Returns true if the transaction's status is successful.
    pub(crate) fn is_success(&self) -> bool {
        self.status == 1
    }

    pub(crate) fn receipt(&self) -> Result<&TransactionReceipt, ProtosError> {
        self.receipt
            .as_ref()
            .ok_or(ProtosError::TransactionTraceMissingReceipt)
    }

    /// Reads the raw `v` field as a big-endian integer.
    ///
    /// Firehose writes it as Go `big.Int` bytes, which are big-endian with
    /// leading zeros stripped, so the field is 0 to 8 bytes wide in practice.
    /// An EIP-155 `v` is `chain_id * 2 + 35 + parity`, so on any chain with an
    /// id above 110 it does not fit in one byte: Sepolia's is 22,310,257 or
    /// 22,310,258, four bytes wide. Reading only the first byte, as this used
    /// to, silently mis-parsed every legacy transaction off mainnet.
    fn v(&self) -> Result<u64, ProtosError> {
        if self.v.len() > 8 {
            return Err(ProtosError::TraceSignatureInvalid(
                EcdsaComponent::V.to_string(),
                hex::encode(&self.v),
            ));
        }

        let mut buf = [0u8; 8];
        buf[8 - self.v.len()..].copy_from_slice(&self.v);
        Ok(u64::from_be_bytes(buf))
    }

    fn signature_v(&self, cfg: &ChainConfig) -> Result<SignatureV, ProtosError> {
        parse_v(self.v()?, cfg)
    }
}

#[derive(Clone, Debug)]
enum EcdsaComponent {
    R,
    S,
    V,
}

impl Display for EcdsaComponent {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            EcdsaComponent::R => write!(f, "R"),
            EcdsaComponent::S => write!(f, "S"),
            EcdsaComponent::V => write!(f, "V"),
        }
    }
}

impl TryFrom<&TransactionTrace> for TxKind {
    type Error = ProtosError;

    fn try_from(trace: &TransactionTrace) -> Result<Self, Self::Error> {
        let first_call = trace
            .calls
            .first()
            .ok_or(ProtosError::TransactionMissingCall)?;

        match first_call.call_type() {
            CallType::Create => Ok(TxKind::Create),
            _ => {
                // The `alloy_primitives` `TxKind` classifies all non-`Create` call types as a `Call`.
                debug!(
                    "Transaction trace has a non-`Create` call type: {:?}",
                    first_call
                );
                let address = Address::from_slice(trace.to.as_slice());
                Ok(TxKind::Call(address))
            }
        }
    }
}

impl TryFrom<&TransactionTrace> for Address {
    type Error = ProtosError;

    fn try_from(trace: &TransactionTrace) -> Result<Self, Self::Error> {
        let address = Address::from_slice(trace.to.as_slice());
        Ok(address)
    }
}

/// Rebuilds a transaction's ECDSA signature, reading `v` against `cfg`.
pub fn signature_from_trace(
    trace: &TransactionTrace,
    cfg: &ChainConfig,
) -> Result<Signature, ProtosError> {
    use EcdsaComponent::*;

    // R and S are big-endian integers that may be shorter than 32 bytes,
    // because the producer strips their leading zero bytes. See
    // `ecdsa_component_to_u256`.
    let r = ecdsa_component_to_u256(&trace.r, R)?;
    let s = ecdsa_component_to_u256(&trace.s, S)?;

    Ok(Signature::new(r, s, trace.signature_v(cfg)?.odd_parity))
}

impl TryFrom<&TransactionTrace> for Signature {
    type Error = ProtosError;

    /// Reads the trace as a mainnet transaction. Use [`signature_from_trace`]
    /// for any other network.
    fn try_from(trace: &TransactionTrace) -> Result<Self, Self::Error> {
        signature_from_trace(trace, &ChainConfig::mainnet())
    }
}

impl TryFrom<&TransactionTrace> for reth_primitives::TxType {
    type Error = ProtosError;

    fn try_from(trace: &TransactionTrace) -> Result<Self, Self::Error> {
        match Type::try_from(trace.r#type) {
            Ok(tx_type) => Ok(TxType::from(tx_type)),
            Err(e) => Err(ProtosError::TxTypeConversion(e.to_string())),
        }
    }
}

/// Rebuilds a transaction from its trace as it was signed on `cfg`'s network.
///
/// The chain id is part of the signed payload of every typed transaction and of
/// every EIP-155 legacy transaction, so this is what makes the reconstructed
/// transaction root correct off mainnet.
pub fn transaction_from_trace(
    trace: &TransactionTrace,
    cfg: &ChainConfig,
) -> Result<Transaction, ProtosError> {
    {
        let tx_type = reth_primitives::TxType::try_from(trace)?;
        let nonce = trace.nonce;
        let gas_price = get_u128_or_default(&trace.gas_price)?;
        let gas_limit = trace.gas_limit;
        let to = TxKind::try_from(trace)?;
        let value = Uint::from(get_u128_or_default(&trace.value)?);
        let input = Bytes::copy_from_slice(trace.input.as_slice());
        let chain_id = cfg.chain_id;

        let transaction: Transaction = match tx_type {
            TxType::Legacy => Transaction::Legacy(TxLegacy {
                // Pre-EIP-155 transactions commit to no chain id at all, and
                // adding one would change the payload that was signed.
                chain_id: trace.signature_v(cfg)?.chain_id,
                nonce,
                gas_price,
                gas_limit,
                to,
                value,
                input,
            }),
            TxType::Eip2930 => Transaction::Eip2930(TxEip2930 {
                chain_id,
                nonce,
                gas_price,
                gas_limit,
                to,
                value,
                access_list: AccessList::try_from(trace)?,
                input,
            }),
            TxType::Eip1559 => Transaction::Eip1559(TxEip1559 {
                chain_id,
                nonce,
                gas_limit,
                max_fee_per_gas: get_u128_or_default(&trace.max_fee_per_gas)?,
                max_priority_fee_per_gas: get_u128_or_default(&trace.max_priority_fee_per_gas)?,
                to,
                value,
                access_list: AccessList::try_from(trace)?,
                input,
            }),
            TxType::Eip4844 => Transaction::Eip4844(TxEip4844 {
                chain_id,
                nonce,
                gas_limit,
                max_fee_per_gas: get_u128_or_default(&trace.max_fee_per_gas)?,
                max_priority_fee_per_gas: get_u128_or_default(&trace.max_priority_fee_per_gas)?,
                to: Address::try_from(trace)?,
                value,
                access_list: AccessList::try_from(trace)?,
                blob_versioned_hashes: repeated_bytes_to_b256(&trace.blob_hashes)?,
                max_fee_per_blob_gas: get_u128_or_default(&trace.blob_gas_fee_cap)?,
                input,
            }),
            TxType::Eip7702 => Transaction::Eip7702(TxEip7702 {
                chain_id,
                nonce,
                gas_limit,
                max_fee_per_gas: get_u128_or_default(&trace.max_fee_per_gas)?,
                max_priority_fee_per_gas: get_u128_or_default(&trace.max_priority_fee_per_gas)?,
                // EIP-7702 transactions cannot create contracts, so the recipient
                // is always an address rather than a `TxKind`.
                to: Address::try_from(trace)?,
                value,
                access_list: AccessList::try_from(trace)?,
                authorization_list: trace
                    .set_code_authorizations
                    .iter()
                    .map(SignedAuthorization::try_from)
                    .collect::<Result<Vec<_>, _>>()?,
                input,
            }),
        };

        Ok(transaction)
    }
}

impl TryFrom<&TransactionTrace> for Transaction {
    type Error = ProtosError;

    /// Reads the trace as a mainnet transaction. Use [`transaction_from_trace`]
    /// for any other network.
    fn try_from(trace: &TransactionTrace) -> Result<Self, Self::Error> {
        transaction_from_trace(trace, &ChainConfig::mainnet())
    }
}

fn get_u128_or_default(opt_big_int: &Option<BigInt>) -> Result<u128, ProtosError> {
    let big_int = match opt_big_int {
        Some(gas_price) => gas_price,
        None => &BigInt { bytes: vec![0] },
    };
    u128::try_from(big_int)
}

fn repeated_bytes_to_b256(repeated_bytes: &[Vec<u8>]) -> Result<Vec<B256>, ProtosError> {
    repeated_bytes
        .iter()
        .map(|bytes| {
            let bytes_array: [u8; 32] = bytes
                .as_slice()
                .try_into()
                .map_err(|_| ProtosError::KzgVersionedHashInvalid)?;
            Ok(B256::from(bytes_array))
        })
        .collect()
}

/// Rebuilds the signed transaction envelope for `cfg`'s network.
pub fn envelope_from_trace(
    trace: &TransactionTrace,
    cfg: &ChainConfig,
) -> Result<EthereumTxEnvelope<TxEip4844>, ProtosError> {
    {
        let tx = transaction_from_trace(trace, cfg)?;
        let signature = signature_from_trace(trace, cfg)?;
        let hash = FixedBytes::<32>::from_slice(trace.hash.as_slice());

        let envelope = match tx {
            Transaction::Legacy(tx) => {
                EthereumTxEnvelope::Legacy(Signed::new_unchecked(tx, signature, hash))
            }
            Transaction::Eip2930(tx) => {
                EthereumTxEnvelope::Eip2930(Signed::new_unchecked(tx, signature, hash))
            }
            Transaction::Eip1559(tx) => {
                EthereumTxEnvelope::Eip1559(Signed::new_unchecked(tx, signature, hash))
            }
            Transaction::Eip4844(tx) => {
                EthereumTxEnvelope::Eip4844(Signed::new_unchecked(tx, signature, hash))
            }
            Transaction::Eip7702(tx) => {
                EthereumTxEnvelope::Eip7702(Signed::new_unchecked(tx, signature, hash))
            }
        };

        Ok(envelope)
    }
}

impl TryFrom<&TransactionTrace> for EthereumTxEnvelope<TxEip4844> {
    type Error = ProtosError;

    /// Reads the trace as a mainnet transaction. Use [`envelope_from_trace`]
    /// for any other network.
    fn try_from(trace: &TransactionTrace) -> Result<Self, Self::Error> {
        envelope_from_trace(trace, &ChainConfig::mainnet())
    }
}

impl TryFrom<&TransactionTrace> for AccessList {
    type Error = ProtosError;

    fn try_from(trace: &TransactionTrace) -> Result<Self, Self::Error> {
        let access_list_items = trace
            .access_list
            .iter()
            .map(AccessListItem::try_from)
            .collect::<Result<Vec<AccessListItem>, Self::Error>>()?;

        Ok(AccessList(access_list_items))
    }
}

impl TryFrom<&BigInt> for u128 {
    type Error = ProtosError;

    fn try_from(value: &BigInt) -> Result<Self, Self::Error> {
        let slice = value.bytes.as_slice();
        let n =
            U128::try_from_be_slice(slice).ok_or(ProtosError::BigIntInvalid(hex::encode(slice)))?;
        Ok(u128::from_le_bytes(n.to_le_bytes()))
    }
}

#[cfg(test)]
mod tests {
    use crate::ethereum_v2::Call;

    use super::*;
    use alloy_primitives::Address;

    #[test]
    fn test_get_u128_or_default() {
        let valid_bigint = BigInt {
            bytes: vec![0, 0, 0, 1],
        };
        let result = get_u128_or_default(&Some(valid_bigint)).unwrap();
        assert_eq!(result, 1);

        let result = get_u128_or_default(&None).unwrap();
        assert_eq!(result, 0);
    }

    #[test]
    fn test_repeated_bytes_to_b256() {
        let fixed_bytes: Vec<B256> = vec![
            B256::new([
                1, 240, 29, 33, 169, 15, 200, 181, 150, 148, 142, 29, 46, 20, 144, 215, 102, 238,
                246, 129, 199, 221, 212, 170, 90, 3, 150, 231, 80, 204, 79, 133,
            ]),
            B256::new([
                1, 89, 24, 242, 52, 32, 222, 110, 23, 123, 102, 85, 121, 62, 97, 139, 2, 40, 33,
                209, 143, 114, 48, 122, 174, 19, 160, 94, 50, 132, 48, 50,
            ]),
        ];

        let repeated_bytes: Vec<Vec<u8>> = vec![
            [
                1, 240, 29, 33, 169, 15, 200, 181, 150, 148, 142, 29, 46, 20, 144, 215, 102, 238,
                246, 129, 199, 221, 212, 170, 90, 3, 150, 231, 80, 204, 79, 133,
            ]
            .to_vec(),
            [
                1, 89, 24, 242, 52, 32, 222, 110, 23, 123, 102, 85, 121, 62, 97, 139, 2, 40, 33,
                209, 143, 114, 48, 122, 174, 19, 160, 94, 50, 132, 48, 50,
            ]
            .to_vec(),
        ];
        let result = repeated_bytes_to_b256(&repeated_bytes).unwrap();
        assert_eq!(result, fixed_bytes);

        let repeated_bytes_too_short: Vec<Vec<u8>> = vec![
            [
                1, 240, 29, 33, 169, 15, 200, 181, 150, 148, 142, 29, 46, 20, 144, 215, 102, 238,
                246, 129, 199, 221, 212, 170, 90, 3, 150, 231, 80, 204, 79, 133,
            ]
            .to_vec(),
            [1, 89, 24, 242, 52, 32, 222, 110, 23].to_vec(),
        ];
        let result = repeated_bytes_to_b256(&repeated_bytes_too_short);
        assert!(matches!(result, Err(ProtosError::KzgVersionedHashInvalid)));
    }

    /// The EIP-155 `v` table, across the three networks with presets.
    ///
    /// Sepolia's and Hoodi's values are the ones a single-byte read cannot
    /// represent at all: 11155111 * 2 + 35 = 22,310,257, four bytes wide.
    #[test]
    fn parse_v_table() {
        let mainnet = ChainConfig::mainnet();
        let sepolia = ChainConfig::sepolia();
        let hoodi = ChainConfig::hoodi();

        // Typed (EIP-2718) transactions: y-parity, no chain id.
        for (v, odd) in [(0u64, false), (1, true)] {
            for cfg in [&mainnet, &sepolia, &hoodi] {
                assert_eq!(
                    parse_v(v, cfg).unwrap(),
                    SignatureV {
                        chain_id: None,
                        odd_parity: odd
                    }
                );
            }
        }

        // Pre-EIP-155 legacy: no chain id on any network.
        for (v, odd) in [(27u64, false), (28, true)] {
            for cfg in [&mainnet, &sepolia, &hoodi] {
                assert_eq!(
                    parse_v(v, cfg).unwrap(),
                    SignatureV {
                        chain_id: None,
                        odd_parity: odd
                    }
                );
            }
        }

        // EIP-155 legacy: v = chain_id * 2 + 35 + parity.
        let cases = [
            (&mainnet, 37u64, 1u64, false),
            (&mainnet, 38, 1, true),
            (&sepolia, 22_310_257, 11_155_111, false),
            (&sepolia, 22_310_258, 11_155_111, true),
            (&hoodi, 1_120_131, 560_048, false),
            (&hoodi, 1_120_132, 560_048, true),
        ];
        for (cfg, v, chain_id, odd) in cases {
            assert_eq!(
                parse_v(v, cfg).unwrap(),
                SignatureV {
                    chain_id: Some(chain_id),
                    odd_parity: odd
                },
                "v = {v}"
            );
        }
    }

    #[test]
    fn parse_v_rejects_a_chain_id_the_config_does_not_name() {
        // A Sepolia transaction read as mainnet must fail loudly rather than
        // reconstruct against the wrong chain id and yield a wrong root.
        let error = parse_v(22_310_257, &ChainConfig::mainnet()).unwrap_err();

        assert!(matches!(
            error,
            ProtosError::ChainIdMismatch {
                expected: 1,
                found: 11_155_111
            }
        ));
    }

    #[test]
    fn parse_v_rejects_reserved_values() {
        // 2..=26 and 29..=34 encode nothing.
        for v in [2u64, 26, 29, 34] {
            assert!(matches!(
                parse_v(v, &ChainConfig::mainnet()).unwrap_err(),
                ProtosError::TraceSignatureInvalid(_, _)
            ));
        }
    }

    /// The raw field is big-endian, so a multi-byte `v` must read as one
    /// integer rather than as its first byte.
    #[test]
    fn v_field_is_read_big_endian() {
        // 22,310,257 = 0x01546D71.
        let trace = TransactionTrace {
            v: vec![0x01, 0x54, 0x6d, 0x71],
            ..Default::default()
        };
        assert_eq!(trace.v().unwrap(), 22_310_257);

        // An absent v is zero, matching Go's big.Int.Bytes() for zero.
        let empty = TransactionTrace::default();
        assert_eq!(empty.v().unwrap(), 0);

        let too_wide = TransactionTrace {
            v: vec![0xff; 9],
            ..Default::default()
        };
        assert!(too_wide.v().is_err());
    }

    /// A Sepolia legacy transaction reconstructs with Sepolia's chain id, and
    /// the same trace read as mainnet is refused.
    #[test]
    fn legacy_transaction_takes_chain_id_from_config() {
        let trace = TransactionTrace {
            r#type: Type::TrxTypeLegacy as i32,
            nonce: 1,
            gas_price: Some(BigInt { bytes: vec![1] }),
            gas_limit: 21000,
            to: Address::from_slice(&[0x02; 20]).to_vec(),
            value: Some(BigInt { bytes: vec![5] }),
            calls: vec![Call::default()],
            r: vec![0x01; 32],
            s: vec![0x02; 32],
            v: vec![0x01, 0x54, 0x6d, 0x71],
            hash: vec![0; 32],
            ..Default::default()
        };

        let tx = transaction_from_trace(&trace, &ChainConfig::sepolia()).unwrap();
        match tx {
            Transaction::Legacy(tx) => assert_eq!(tx.chain_id, Some(11_155_111)),
            _ => panic!("Expected Legacy transaction"),
        }

        assert!(matches!(
            transaction_from_trace(&trace, &ChainConfig::mainnet()).unwrap_err(),
            ProtosError::ChainIdMismatch { .. }
        ));
    }

    /// Pre-EIP-155 transactions commit to no chain id, on any network.
    #[test]
    fn pre_eip155_legacy_transaction_has_no_chain_id() {
        let trace = TransactionTrace {
            r#type: Type::TrxTypeLegacy as i32,
            gas_price: Some(BigInt { bytes: vec![1] }),
            to: Address::from_slice(&[0x02; 20]).to_vec(),
            calls: vec![Call::default()],
            r: vec![0x01; 32],
            s: vec![0x02; 32],
            v: vec![27],
            ..Default::default()
        };

        for cfg in [ChainConfig::mainnet(), ChainConfig::sepolia()] {
            match transaction_from_trace(&trace, &cfg).unwrap() {
                Transaction::Legacy(tx) => assert_eq!(tx.chain_id, None),
                _ => panic!("Expected Legacy transaction"),
            }
        }
    }

    /// Typed transactions carry the chain id in their own field, taken straight
    /// from the config rather than from `v`.
    #[test]
    fn typed_transactions_take_chain_id_from_config() {
        let trace = TransactionTrace {
            r#type: Type::TrxTypeDynamicFee as i32,
            max_fee_per_gas: Some(BigInt { bytes: vec![1] }),
            max_priority_fee_per_gas: Some(BigInt { bytes: vec![1] }),
            gas_limit: 21000,
            to: Address::from_slice(&[0x02; 20]).to_vec(),
            calls: vec![Call::default()],
            r: vec![0x01; 32],
            s: vec![0x02; 32],
            v: vec![1],
            ..Default::default()
        };

        match transaction_from_trace(&trace, &ChainConfig::sepolia()).unwrap() {
            Transaction::Eip1559(tx) => assert_eq!(tx.chain_id, 11_155_111),
            _ => panic!("Expected Eip1559 transaction"),
        }
        match transaction_from_trace(&trace, &ChainConfig::hoodi()).unwrap() {
            Transaction::Eip1559(tx) => assert_eq!(tx.chain_id, 560_048),
            _ => panic!("Expected Eip1559 transaction"),
        }
    }

    #[test]
    fn test_transaction_trace_to_txkind() {
        let trace = TransactionTrace {
            to: Address::from_slice(&[0x00; 20]).to_vec(),
            calls: vec![Call::default()],
            ..Default::default()
        };
        let tx_kind = TxKind::try_from(&trace).unwrap();
        assert_eq!(tx_kind, TxKind::Call(Address::from_slice(&[0x00; 20])));
    }

    #[test]
    fn test_transaction_trace_to_address() {
        let trace = TransactionTrace {
            to: Address::from_slice(&[0x00; 20]).to_vec(),
            ..Default::default()
        };
        let tx_address = Address::try_from(&trace).unwrap();
        assert_eq!(tx_address, Address::from_slice(&[0x00; 20]));
    }

    #[test]
    fn test_transaction_trace_to_signature() {
        let mut trace = TransactionTrace {
            r: {
                let mut vec = vec![0x00; 31];
                vec.push(0x01);
                vec
            },
            s: {
                let mut vec = vec![0x00; 31];
                vec.push(0x01);
                vec
            },
            v: vec![27],
            ..Default::default()
        };

        let signature = Signature::try_from(&trace).unwrap();
        assert_eq!(signature.r(), U256::from(1));
        assert_eq!(signature.s(), U256::from(1));
        assert!(!signature.v());

        trace.v = vec![28];
        assert!(Signature::try_from(&trace).unwrap().v());
    }

    #[test]
    fn signature_accepts_scalars_shorter_than_32_bytes() {
        // Firehose emits `r` and `s` as Go big.Int bytes with leading zeros
        // stripped, so a scalar below 2^248 arrives short. Mainnet block
        // 25,634,473 contains such a transaction at index 118; rejecting it made
        // the whole block fail to verify.
        let trace = TransactionTrace {
            r: vec![0x07; 31],
            s: vec![0x09; 30],
            v: vec![27],
            ..Default::default()
        };

        let signature = Signature::try_from(&trace).unwrap();

        assert_eq!(signature.r(), U256::from_be_slice(&[0x07; 31]));
        assert_eq!(signature.s(), U256::from_be_slice(&[0x09; 30]));
    }

    #[test]
    fn signature_rejects_scalars_longer_than_32_bytes() {
        let trace = TransactionTrace {
            r: vec![0x07; 33],
            s: vec![0x09; 32],
            v: vec![27],
            ..Default::default()
        };

        let error = Signature::try_from(&trace).unwrap_err();

        assert!(matches!(error, ProtosError::TraceSignatureInvalid(_, _)));
    }

    #[test]
    fn test_transaction_trace_conversion() {
        // Test each `TxType` case with representative data

        // Legacy transaction
        let mut trace = TransactionTrace {
            r#type: Type::TrxTypeLegacy as i32,
            nonce: 1,
            gas_price: Some(BigInt {
                bytes: vec![0, 0, 1],
            }),
            gas_limit: 21000,
            to: Address::from_slice(&[0x02; 20]).to_vec(),
            value: Some(BigInt {
                bytes: vec![0, 0, 5],
            }),
            input: vec![0x01, 0x02, 0x03],
            calls: vec![Call::default()],
            ..Default::default()
        };

        let tx = Transaction::try_from(&trace).unwrap();
        match tx {
            Transaction::Legacy(tx) => {
                assert_eq!(tx.nonce, 1);
                assert_eq!(tx.gas_price, 1);
                assert_eq!(tx.gas_limit, 21000);
                assert_eq!(tx.value, Uint::from(5));
            }
            _ => panic!("Expected Legacy transaction"),
        }

        // EIP-2930 transaction
        trace.r#type = Type::TrxTypeAccessList as i32;
        let tx = Transaction::try_from(&trace).unwrap();
        assert!(matches!(tx, Transaction::Eip2930(_)));

        // EIP-1559 transaction
        trace.r#type = Type::TrxTypeDynamicFee as i32;
        let tx = Transaction::try_from(&trace).unwrap();
        assert!(matches!(tx, Transaction::Eip1559(_)));

        // EIP-4844 transaction
        trace.r#type = Type::TrxTypeBlob as i32;
        let tx = Transaction::try_from(&trace).unwrap();
        assert!(matches!(tx, Transaction::Eip4844(_)));
    }

    #[test]
    fn test_access_list_conversion() {
        let trace = TransactionTrace::default();
        let access_list = AccessList::try_from(&trace).unwrap();
        assert_eq!(access_list.0.len(), trace.access_list.len());
    }

    #[test]
    fn test_invalid_bigint_conversion() {
        let invalid_bigint = BigInt {
            bytes: vec![0xFF; 17],
        }; // More than 16 bytes, should fail
        let result: Result<u128, ProtosError> = u128::try_from(&invalid_bigint);
        assert!(result.is_err());
    }

    #[test]
    fn legacy_envelope_conversion() {
        let trace = TransactionTrace {
            r#type: Type::TrxTypeLegacy as i32,
            nonce: 1,
            gas_price: Some(BigInt {
                bytes: vec![0, 0, 1],
            }),
            gas_limit: 21000,
            to: Address::from_slice(&[0x02; 20]).to_vec(),
            value: Some(BigInt {
                bytes: vec![0, 0, 5],
            }),
            input: vec![0x01, 0x02, 0x03],
            calls: vec![Call::default()],
            r: vec![0; 32],
            s: vec![0; 32],
            v: vec![27],
            hash: vec![0; 32],
            ..Default::default()
        };

        let envelope = EthereumTxEnvelope::try_from(&trace).unwrap();
        assert!(matches!(envelope, EthereumTxEnvelope::Legacy(_)));
    }

    #[test]
    fn eip2930_envelope_conversion() {
        let trace = TransactionTrace {
            r#type: Type::TrxTypeAccessList as i32,
            nonce: 1,
            gas_price: Some(BigInt {
                bytes: vec![0, 0, 1],
            }),
            gas_limit: 21000,
            to: Address::from_slice(&[0x02; 20]).to_vec(),
            value: Some(BigInt {
                bytes: vec![0, 0, 5],
            }),
            input: vec![0x01, 0x02, 0x03],
            calls: vec![Call::default()],
            r: vec![0; 32],
            s: vec![0; 32],
            v: vec![27],
            hash: vec![0; 32],
            ..Default::default()
        };

        let envelope = EthereumTxEnvelope::try_from(&trace).unwrap();
        assert!(matches!(envelope, EthereumTxEnvelope::Eip2930(_)));
    }

    #[test]
    fn eip1559_envelope_conversion() {
        let trace = TransactionTrace {
            r#type: Type::TrxTypeDynamicFee as i32,
            nonce: 1,
            max_fee_per_gas: Some(BigInt {
                bytes: vec![0, 0, 1],
            }),
            max_priority_fee_per_gas: Some(BigInt { bytes: vec![0, 1] }),
            gas_limit: 21000,
            to: Address::from_slice(&[0x02; 20]).to_vec(),
            value: Some(BigInt {
                bytes: vec![0, 0, 5],
            }),
            input: vec![0x01, 0x02, 0x03],
            calls: vec![Call::default()],
            r: vec![0; 32],
            s: vec![0; 32],
            v: vec![27],
            hash: vec![0; 32],
            ..Default::default()
        };

        let envelope = EthereumTxEnvelope::try_from(&trace).unwrap();
        assert!(matches!(envelope, EthereumTxEnvelope::Eip1559(_)));
    }

    #[test]
    fn eip4844_envelope_conversion() {
        let trace = TransactionTrace {
            r#type: Type::TrxTypeBlob as i32,
            nonce: 1,
            max_fee_per_gas: Some(BigInt {
                bytes: vec![0, 0, 1],
            }),
            max_priority_fee_per_gas: Some(BigInt { bytes: vec![0, 1] }),
            blob_gas_fee_cap: Some(BigInt { bytes: vec![0, 1] }),
            gas_limit: 21000,
            to: Address::from_slice(&[0x02; 20]).to_vec(),
            value: Some(BigInt {
                bytes: vec![0, 0, 5],
            }),
            input: vec![0x01, 0x02, 0x03],
            calls: vec![Call::default()],
            r: vec![0; 32],
            s: vec![0; 32],
            v: vec![27],
            hash: vec![0; 32],
            ..Default::default()
        };

        let envelope = EthereumTxEnvelope::try_from(&trace).unwrap();
        assert!(matches!(envelope, EthereumTxEnvelope::Eip4844(_)));
    }

    #[test]
    fn envelope_conversion_preserves_tx_type() {
        let test_cases = vec![
            (Type::TrxTypeLegacy as i32, "Legacy"),
            (Type::TrxTypeAccessList as i32, "Eip2930"),
            (Type::TrxTypeDynamicFee as i32, "Eip1559"),
            (Type::TrxTypeBlob as i32, "Eip4844"),
        ];

        for (tx_type, expected_name) in test_cases {
            let trace = TransactionTrace {
                r#type: tx_type,
                nonce: 1,
                gas_price: Some(BigInt {
                    bytes: vec![0, 0, 1],
                }),
                max_fee_per_gas: Some(BigInt {
                    bytes: vec![0, 0, 1],
                }),
                max_priority_fee_per_gas: Some(BigInt { bytes: vec![0, 1] }),
                blob_gas_fee_cap: Some(BigInt { bytes: vec![0, 1] }),
                gas_limit: 21000,
                to: Address::from_slice(&[0x02; 20]).to_vec(),
                value: Some(BigInt {
                    bytes: vec![0, 0, 5],
                }),
                input: vec![0x01, 0x02, 0x03],
                calls: vec![Call::default()],
                r: vec![0; 32],
                s: vec![0; 32],
                v: vec![27],
                hash: vec![0; 32],
                ..Default::default()
            };

            let envelope = EthereumTxEnvelope::try_from(&trace);
            assert!(
                envelope.is_ok(),
                "expected successful conversion for {expected_name}"
            );
        }
    }

    /// A well-formed authorization tuple with a multi-byte chain id, an `r`
    /// short enough that Firehose's leading-zero trimming makes it 31 bytes,
    /// and a full-width `s`.
    fn set_code_authorization() -> SetCodeAuthorization {
        SetCodeAuthorization {
            discarded: false,
            // 11155111 (Sepolia) = 0x00AA36A7, big-endian, leading zero trimmed.
            chain_id: vec![0xaa, 0x36, 0xa7],
            address: vec![0x03; 20],
            nonce: 42,
            v: 1,
            r: vec![0x07; 31],
            s: vec![0x09; 32],
            authority: None,
        }
    }

    #[test]
    fn set_code_authorization_conversion() {
        let auth = set_code_authorization();

        let signed = SignedAuthorization::try_from(&auth).unwrap();

        assert_eq!(signed.chain_id, U256::from(11_155_111u64));
        assert_eq!(signed.address, Address::from_slice(&[0x03; 20]));
        assert_eq!(signed.nonce, 42);
        assert_eq!(signed.y_parity(), 1);
        // A 31-byte `r` is a 31-byte big-endian integer, not a left-shifted one.
        assert_eq!(signed.r(), U256::from_be_slice(&[0x07; 31]));
        assert_eq!(signed.s(), U256::from_be_slice(&[0x09; 32]));
    }

    #[test]
    fn set_code_authorization_conversion_keeps_discarded_entries() {
        // `discarded` records that the chain ignored the tuple during execution.
        // The transaction envelope still commits to it, so conversion must not
        // treat it differently from an applied authorization.
        let applied = set_code_authorization();
        let discarded = SetCodeAuthorization {
            discarded: true,
            ..set_code_authorization()
        };

        let from_applied = SignedAuthorization::try_from(&applied).unwrap();
        let from_discarded = SignedAuthorization::try_from(&discarded).unwrap();

        assert_eq!(from_applied, from_discarded);
    }

    #[test]
    fn set_code_authorization_conversion_tolerates_empty_authority() {
        // Upstream leaves `authority` empty when it cannot be recovered. It is
        // convenience metadata, not part of the signed tuple.
        let auth = SetCodeAuthorization {
            authority: Some(Vec::new()),
            ..set_code_authorization()
        };

        assert!(SignedAuthorization::try_from(&auth).is_ok());
    }

    #[test]
    fn set_code_authorization_conversion_rejects_malformed_address() {
        // Upstream did not populate `address` on the chains where EIP-7702 first
        // activated. Reconstruction is impossible without it, and silently using
        // a zero address would yield a wrong transaction root.
        let auth = SetCodeAuthorization {
            address: Vec::new(),
            ..set_code_authorization()
        };

        let error = SignedAuthorization::try_from(&auth).unwrap_err();

        assert!(matches!(error, ProtosError::SetCodeAuthorizationInvalid(_)));
    }

    #[test]
    fn set_code_authorization_conversion_rejects_oversized_signature() {
        let auth = SetCodeAuthorization {
            r: vec![0x01; 33],
            ..set_code_authorization()
        };

        let error = SignedAuthorization::try_from(&auth).unwrap_err();

        assert!(matches!(error, ProtosError::TraceSignatureInvalid(_, _)));
    }

    #[test]
    fn eip7702_envelope_conversion() {
        let trace = TransactionTrace {
            r#type: Type::TrxTypeSetCode as i32,
            nonce: 1,
            max_fee_per_gas: Some(BigInt {
                bytes: vec![0, 0, 1],
            }),
            max_priority_fee_per_gas: Some(BigInt { bytes: vec![0, 1] }),
            gas_limit: 21000,
            to: Address::from_slice(&[0x02; 20]).to_vec(),
            value: Some(BigInt {
                bytes: vec![0, 0, 5],
            }),
            input: vec![0x01, 0x02, 0x03],
            calls: vec![Call::default()],
            set_code_authorizations: vec![set_code_authorization()],
            r: vec![0; 32],
            s: vec![0; 32],
            v: vec![27],
            hash: vec![0; 32],
            ..Default::default()
        };

        let envelope = EthereumTxEnvelope::try_from(&trace).unwrap();

        assert!(matches!(envelope, EthereumTxEnvelope::Eip7702(_)));

        let tx = Transaction::try_from(&trace).unwrap();
        match tx {
            Transaction::Eip7702(tx) => {
                assert_eq!(tx.authorization_list.len(), 1);
                assert_eq!(tx.to, Address::from_slice(&[0x02; 20]));
            }
            _ => panic!("Expected Eip7702 transaction"),
        }
    }

    #[test]
    fn set_code_trace_maps_to_eip7702_tx_type() {
        let trace = TransactionTrace {
            r#type: Type::TrxTypeSetCode as i32,
            ..Default::default()
        };

        assert_eq!(
            reth_primitives::TxType::try_from(&trace).unwrap(),
            reth_primitives::TxType::Eip7702
        );
    }

    #[test]
    fn transaction_to_reth_tx_type() {
        let legacy_trace = TransactionTrace {
            r#type: Type::TrxTypeLegacy as i32,
            ..Default::default()
        };
        assert_eq!(
            reth_primitives::TxType::try_from(&legacy_trace).unwrap(),
            reth_primitives::TxType::Legacy
        );

        let eip2930_trace = TransactionTrace {
            r#type: Type::TrxTypeAccessList as i32,
            ..Default::default()
        };
        assert_eq!(
            reth_primitives::TxType::try_from(&eip2930_trace).unwrap(),
            reth_primitives::TxType::Eip2930
        );

        let eip1559_trace = TransactionTrace {
            r#type: Type::TrxTypeDynamicFee as i32,
            ..Default::default()
        };
        assert_eq!(
            reth_primitives::TxType::try_from(&eip1559_trace).unwrap(),
            reth_primitives::TxType::Eip1559
        );

        let eip4844_trace = TransactionTrace {
            r#type: Type::TrxTypeBlob as i32,
            ..Default::default()
        };
        assert_eq!(
            reth_primitives::TxType::try_from(&eip4844_trace).unwrap(),
            reth_primitives::TxType::Eip4844
        );
    }
}
