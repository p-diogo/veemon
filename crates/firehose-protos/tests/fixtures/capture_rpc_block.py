#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2024- Semiotic AI, Inc.
# SPDX-License-Identifier: Apache-2.0
"""Build a `sf.ethereum.type.v2.Block` fixture from public JSON-RPC data.

Provenance, stated plainly: this does NOT capture from a Firehose endpoint. It
reads a block and its receipts over standard JSON-RPC and assembles the
protobuf message that a Firehose producer would emit for the same block. The
chain data (header roots, transactions, signatures, receipts, logs) is real and
unmodified; the *container* is rebuilt here.

What that means for a test using the fixture: asserting that veemon's
reconstruction reproduces the header's transactions/receipts roots and block
hash is a genuine check, because those roots come from the chain and any error
in reconstruction changes the computed value. What it does NOT independently
establish is Firehose's own byte-level encoding conventions, since this script
chooses them. Those conventions are instead taken from the upstream producer
source and cited below, and are re-checked against a real Firehose capture by
the `#[ignore]`-gated tests in tests/firehose_capture.rs.

Encoding conventions, from streamingfast/firehose-ethereum @ develop:

  block/converter.go:140-142
      V: pbeth.NewBigInt(int64(transaction.V)).Bytes
      R: BigIntFromEthUint256(transaction.R).Bytes
      S: BigIntFromEthUint256(transaction.S).Bytes

  types/pb/sf/ethereum/type/v2/type.go:63-70
      func BigIntFromNative(in *big.Int) *BigInt { bytes = in.Bytes() ... }

  block/converter.go:263-274
      func BigIntFromEthUint256 -> bytes.TrimLeft(in32[:], "\x00")

Go's big.Int.Bytes() is big-endian and minimal-length, and BigIntFromEthUint256
explicitly trims leading zero bytes. So `v`, `r`, `s` and every BigInt field are
big-endian with no leading zeros, and `r`/`s` are NOT padded to 32 bytes. This
script reproduces that exactly.

Usage:
    protoc --proto_path=crates/firehose-protos/protos \
           --python_out=<outdir> block.proto
    PYTHONPATH=<outdir> python3 capture_rpc_block.py \
        --rpc https://ethereum-rpc.publicnode.com \
        --block 25634473 \
        --out mainnet_pectra_25634473.binpb
"""

import argparse
import json
import sys
import urllib.request

import block_pb2 as pb

# Some public RPC providers reject urllib's default User-Agent.
HEADERS = {"Content-Type": "application/json", "User-Agent": "curl/8.7.1"}


def rpc(url, method, params, timeout=120):
    body = json.dumps({"jsonrpc": "2.0", "method": method, "params": params, "id": 1})
    req = urllib.request.Request(url, data=body.encode(), headers=HEADERS)
    payload = json.load(urllib.request.urlopen(req, timeout=timeout))
    if "error" in payload:
        raise RuntimeError(f"{method}: {payload['error']}")
    return payload["result"]


def h2b(value):
    """Hex string -> bytes. `None` and "0x" both mean empty."""
    if value is None:
        return b""
    return bytes.fromhex(value[2:] if value.startswith("0x") else value)


def h2i(value):
    return 0 if value is None else int(value, 16)


def minimal_be(value):
    """Integer -> big-endian bytes with no leading zeros (Go big.Int.Bytes())."""
    if value == 0:
        return b""
    return value.to_bytes((value.bit_length() + 7) // 8, "big")


def bigint(hex_or_int):
    n = hex_or_int if isinstance(hex_or_int, int) else h2i(hex_or_int)
    return pb.BigInt(bytes=minimal_be(n))


def build_access_list(entries):
    return [
        pb.AccessTuple(
            address=h2b(e["address"]),
            storage_keys=[h2b(k) for k in e.get("storageKeys", [])],
        )
        for e in entries or []
    ]


def build_authorizations(entries):
    out = []
    for e in entries or []:
        # RPC spells the recovery id `yParity`; some nodes also emit `v`.
        y_parity = e.get("yParity", e.get("v"))
        out.append(
            pb.SetCodeAuthorization(
                chain_id=minimal_be(h2i(e["chainId"])),
                address=h2b(e["address"]),
                nonce=h2i(e["nonce"]),
                v=h2i(y_parity),
                r=minimal_be(h2i(e["r"])),
                s=minimal_be(h2i(e["s"])),
                # `discarded` and `authority` are execution-outcome metadata that
                # JSON-RPC does not expose. Neither participates in the signed
                # payload, so leaving them at their defaults cannot change the
                # reconstructed transaction hash.
            )
        )
    return out


def build_receipt(receipt):
    logs = [
        pb.Log(
            address=h2b(log["address"]),
            topics=[h2b(t) for t in log["topics"]],
            data=h2b(log["data"]),
            index=h2i(log.get("logIndex")),
            blockIndex=h2i(log.get("logIndex")),
        )
        for log in receipt["logs"]
    ]
    return pb.TransactionReceipt(
        # Pre-Byzantium receipts carry a post-state root instead of a status;
        # JSON-RPC exposes it as `root` and omits it from Byzantium on.
        state_root=h2b(receipt.get("root")),
        cumulative_gas_used=h2i(receipt["cumulativeGasUsed"]),
        logs_bloom=h2b(receipt["logsBloom"]),
        logs=logs,
    )


def build_trace(tx, receipt):
    tx_type = h2i(tx.get("type"))
    creates_contract = tx.get("to") is None

    trace = pb.TransactionTrace(
        to=h2b(tx.get("to")),
        nonce=h2i(tx["nonce"]),
        gas_price=bigint(tx.get("gasPrice", "0x0")),
        gas_limit=h2i(tx["gas"]),
        value=bigint(tx["value"]),
        input=h2b(tx["input"]),
        v=minimal_be(h2i(tx.get("v", tx.get("yParity", "0x0")))),
        r=minimal_be(h2i(tx["r"])),
        s=minimal_be(h2i(tx["s"])),
        gas_used=h2i(receipt["gasUsed"]),
        type=tx_type,
        access_list=build_access_list(tx.get("accessList")),
        index=h2i(tx["transactionIndex"]),
        hash=h2b(tx["hash"]),
        # TransactionTraceStatus: SUCCEEDED = 1, FAILED = 2. Pre-Byzantium
        # receipts carry a post-state root instead of a status and JSON-RPC omits
        # the field; the pre-Byzantium receipt encoding does not read success
        # either, so the value cannot affect the receipts root there.
        status=1 if h2i(receipt.get("status", "0x1")) == 1 else 2,
        receipt=build_receipt(receipt),
        # veemon reads only calls[0].call_type, to tell a contract creation from
        # a plain call. The full internal call tree is not needed to rebuild the
        # transactions or receipts trie.
        calls=[pb.Call(call_type=pb.CREATE if creates_contract else pb.CALL)],
        set_code_authorizations=build_authorizations(tx.get("authorizationList")),
    )
    trace.__setattr__("from", h2b(tx["from"]))

    if "maxFeePerGas" in tx:
        trace.max_fee_per_gas.CopyFrom(bigint(tx["maxFeePerGas"]))
    if "maxPriorityFeePerGas" in tx:
        trace.max_priority_fee_per_gas.CopyFrom(bigint(tx["maxPriorityFeePerGas"]))
    if "maxFeePerBlobGas" in tx:
        trace.blob_gas_fee_cap.CopyFrom(bigint(tx["maxFeePerBlobGas"]))
    for blob_hash in tx.get("blobVersionedHashes", []):
        trace.blob_hashes.append(h2b(blob_hash))

    return trace


def build_header(block):
    header = pb.BlockHeader(
        parent_hash=h2b(block["parentHash"]),
        uncle_hash=h2b(block["sha3Uncles"]),
        coinbase=h2b(block["miner"]),
        state_root=h2b(block["stateRoot"]),
        transactions_root=h2b(block["transactionsRoot"]),
        receipt_root=h2b(block["receiptsRoot"]),
        logs_bloom=h2b(block["logsBloom"]),
        difficulty=bigint(block["difficulty"]),
        # `total_difficulty` is deprecated upstream, is not part of the header
        # hash preimage, and post-merge nodes generally stop reporting it. It is
        # left empty rather than guessed.
        total_difficulty=pb.BigInt(bytes=b""),
        number=h2i(block["number"]),
        gas_limit=h2i(block["gasLimit"]),
        gas_used=h2i(block["gasUsed"]),
        extra_data=h2b(block["extraData"]),
        mix_hash=h2b(block["mixHash"]),
        nonce=h2i(block["nonce"]),
        hash=h2b(block["hash"]),
        withdrawals_root=h2b(block.get("withdrawalsRoot")),
    )
    header.timestamp.seconds = h2i(block["timestamp"])

    if block.get("baseFeePerGas") is not None:
        header.base_fee_per_gas.CopyFrom(bigint(block["baseFeePerGas"]))
    if block.get("blobGasUsed") is not None:
        header.blob_gas_used = h2i(block["blobGasUsed"])
    if block.get("excessBlobGas") is not None:
        header.excess_blob_gas = h2i(block["excessBlobGas"])
    if block.get("parentBeaconBlockRoot") is not None:
        header.parent_beacon_root = h2b(block["parentBeaconBlockRoot"])
    if block.get("requestsHash") is not None:
        header.requests_hash = h2b(block["requestsHash"])

    return header


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rpc", required=True, help="JSON-RPC endpoint URL")
    parser.add_argument("--block", required=True, type=int, help="block number")
    parser.add_argument("--out", required=True, help="output .binpb path")
    args = parser.parse_args()

    number = hex(args.block)
    block = rpc(args.rpc, "eth_getBlockByNumber", [number, True])
    if block is None:
        sys.exit(f"block {args.block} not found")
    receipts = rpc(args.rpc, "eth_getBlockReceipts", [number])

    if len(receipts) != len(block["transactions"]):
        sys.exit("receipt count does not match transaction count")

    out = pb.Block(
        hash=h2b(block["hash"]),
        number=h2i(block["number"]),
        size=h2i(block["size"]),
        header=build_header(block),
        transaction_traces=[
            build_trace(tx, receipt)
            for tx, receipt in zip(block["transactions"], receipts)
        ],
        # DetailLevel EXTENDED = 0; the traces here carry receipts and logs but
        # not the full internal call tree, which none of the trie checks read.
        ver=3,
    )

    encoded = out.SerializeToString()
    with open(args.out, "wb") as handle:
        handle.write(encoded)

    types = {}
    for tx in block["transactions"]:
        t = h2i(tx.get("type"))
        types[t] = types.get(t, 0) + 1
    print(f"block      {args.block}")
    print(f"hash       {block['hash']}")
    print(f"txs        {len(block['transactions'])} by type {dict(sorted(types.items()))}")
    print(f"wrote      {args.out} ({len(encoded)} bytes)")


if __name__ == "__main__":
    main()
