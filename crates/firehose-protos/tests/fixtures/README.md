# Block fixtures

## Provenance

These fixtures are **not** Firehose captures. Each one is assembled by
[`capture_rpc_block.py`](capture_rpc_block.py) from public JSON-RPC responses
(`eth_getBlockByNumber` with full transactions, plus `eth_getBlockReceipts`)
into the `sf.ethereum.type.v2.Block` message a Firehose producer would emit for
the same block.

The chain data is real and unmodified: header roots, transactions, signatures,
receipts and logs all come from the chain. Only the protobuf *container* is
rebuilt locally.

## What the fixture tests do and do not establish

They **do** establish that whole-block reconstruction is correct. Asserting
that veemon recomputes the header's `transactionsRoot`, `receiptsRoot` and
block hash is a genuine check: those roots are consensus values, and any error
in rebuilding a transaction, receipt or header field changes the computed
result. That is how the EIP-7702 and `requests_hash` gaps were caught, and how
the short-scalar signature bug was found — mainnet 25,634,473 carries a
transaction whose `s` is 31 bytes.

They **do not** independently establish Firehose's byte-level encoding
conventions, because this script chooses them. Those conventions are instead
taken from the upstream producer source, cited in the script's docstring and
summarised here:

| Field | Encoding | Source |
|---|---|---|
| `BigInt.bytes` | big-endian, leading zeros stripped | `types/pb/sf/ethereum/type/v2/type.go:63-70` (`in.Bytes()`) |
| `TransactionTrace.v` | big-endian via `NewBigInt` | `block/converter.go:140` |
| `TransactionTrace.r`, `.s` | big-endian, **not** zero-padded to 32 | `block/converter.go:141-142`, `:263-274` |

All at `streamingfast/firehose-ethereum@develop`. Go's `big.Int.Bytes()` is
big-endian and minimal-length, and `BigIntFromEthUint256` explicitly trims
leading zero bytes.

To close the gap, [`../firehose_capture.rs`](../firehose_capture.rs) runs the
same assertions against a block captured from a real Firehose endpoint. It is
`#[ignore]`-gated because it needs an endpoint this repository does not ship.

## Fixtures

| File | Chain | Block | Contents |
|---|---|---|---|
| `mainnet_pectra_25634473.binpb` | Ethereum mainnet | 25,634,473 | post-Pectra; 122 txs — 18 legacy, 1 EIP-2930, 99 EIP-1559, 1 EIP-4844, 3 EIP-7702 |
| `sepolia_11371756.binpb` | Sepolia | 11,371,756 | 47 txs — 6 EIP-155 legacy (four-byte `v`), 37 EIP-1559, 4 EIP-4844; deliberately no EIP-7702 |
| `mainnet_pre_byzantium_4369999.binpb` | Ethereum mainnet | 4,369,999 | the last pre-Byzantium block; 22 legacy txs whose receipts use the pre-Byzantium encoding |

Used by `../block_verification.rs` (Pectra) and `../chain_config_verification.rs`
(Sepolia and the pre-Byzantium boundary).

## Regenerating

```sh
protoc --proto_path=crates/firehose-protos/protos \
       --python_out=/tmp/pygen block.proto
PYTHONPATH=/tmp/pygen python3 crates/firehose-protos/tests/fixtures/capture_rpc_block.py \
    --rpc https://ethereum-rpc.publicnode.com \
    --block 25634473 \
    --out crates/firehose-protos/tests/fixtures/mainnet_pectra_25634473.binpb
```

Requires `protobuf` for Python and a `protoc` matching it. Blocks are immutable,
so a regenerated fixture is byte-identical given the same script and endpoint
semantics.
