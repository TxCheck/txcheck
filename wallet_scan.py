"""Resume a completed scan from a checkpoint on the active chain."""

from dataclasses import asdict, dataclass

from nodes import NodeError
from transactions import Exposure, ExposureScan, Transaction, TxInput
from wallet import PublicKey, derive_scripts


@dataclass(frozen=True)
class ScanRequest:
    account: PublicKey
    mainnet: bool
    profiles: tuple
    first: int
    last: int
    start: int
    filename: str


def pack_transaction(height, tx):
    return [
        height, tx.txid.hex(),
        [[entry.prev_txid.hex(), entry.prev_index, entry.script.hex(),
          [item.hex() for item in entry.witness]] for entry in tx.inputs],
        [script.hex() for script in tx.outputs],
    ]


def unpack_transaction(record):
    height, txid, inputs, outputs = record
    return height, Transaction(
        bytes.fromhex(txid),
        [TxInput(bytes.fromhex(prevout), index, bytes.fromhex(script),
                 tuple(bytes.fromhex(item) for item in witness))
         for prevout, index, script, witness in inputs],
        [bytes.fromhex(script) for script in outputs],
    )


def scan_history(node, tip, request, saved, use_core, check, progress):
    if saved is not None:
        if saved["chain"] != tip.chain:
            saved = None
        elif saved["height"] > tip.height:
            raise NodeError(
                f"Your node is at block {tip.height:,}. Wait for it to reach the saved checkpoint "
                f"at block {saved['height']:,} before refreshing."
            )
        elif node.block_hash(saved["height"]) != saved["hash"]:
            progress("The chain changed at the saved checkpoint. Rebuilding wallet history…")
            saved = None

    scripts = {item.script: item for item in derive_scripts(
        request.account, request.profiles, request.first, request.last, check
    )}
    result = ExposureScan(scripts)
    records = list(saved["transactions"]) if saved is not None else []
    for record in records:
        check()
        result.accept(*unpack_transaction(record))
    lower = saved["height"] + 1 if saved is not None else request.start
    if lower <= tip.height:
        if saved is not None:
            progress(f"Refreshing blocks {lower:,}–{tip.height:,} from the saved checkpoint…")
        for height, tx in node.transactions(scripts, tip, lower, check, progress):
            relevant = result.accept(height, tx)
            if relevant or not use_core:
                records.append(pack_transaction(height, tx))
    elif saved is None and use_core:
        raise NodeError("The starting height is above the Bitcoin Core tip.")
    else:
        progress(f"Already scanned through block {tip.height:,}.")
    check()
    if saved is not None and node.block_hash(saved["height"]) != saved["hash"]:
        raise NodeError("The saved checkpoint changed during the scan. Retry the scan.")
    exposures = result.finish()
    snapshot = {
        "chain": tip.chain, "height": tip.height, "hash": tip.block_hash,
        "transactions": records, "exposures": [asdict(row) for row in exposures],
    }
    if saved is not None and "utxo_review" in saved:
        snapshot["utxo_review"] = saved["utxo_review"]
    advanced = saved is None or saved["height"] != tip.height
    return result, exposures, snapshot, advanced


def saved_exposures(snapshot):
    return [Exposure(**row) for row in snapshot["exposures"]]


def describe_coverage(use_core, request, chain, height):
    source = "Bitcoin Core" if use_core else "electrs"
    coverage = f"indices {request.first:,}–{request.last:,} per branch, {source} on {chain} through block {height:,}"
    if use_core:
        coverage += f" (starting at {request.start:,})"
    return coverage
