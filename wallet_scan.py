"""Resume a completed scan from a checkpoint on the active chain."""

from dataclasses import asdict, dataclass
from typing import Optional

from nodes import NodeError
from sparrow import SparrowAddresses
from transactions import Exposure, ExposureScan, Transaction, TxInput
from wallet import PublicKey, derive_scripts


@dataclass(frozen=True)
class ScanRequest:
    account: Optional[PublicKey]
    mainnet: bool
    profiles: tuple
    first: int
    last: int
    start: int
    filename: str
    imported: Optional[SparrowAddresses] = None

    @property
    def progress_filename(self):
        return self.filename.removesuffix(".bin") + "-progress.bin"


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


def scan_history(node, tip, request, saved, check, progress, *, partial=None, save_progress=None):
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

    checkpoint = saved
    if partial is not None and partial["chain"] == tip.chain:
        height = partial["height"]
        if request.start <= height <= tip.height and (saved is None or height > saved["height"]):
            if node.block_hash(height) == partial["hash"]:
                checkpoint = partial
            else:
                progress("The chain changed at the saved progress. Returning to the last valid checkpoint…")

    entries = request.imported.entries if request.imported else derive_scripts(
        request.account, request.profiles, request.first, request.last, check
    )
    scripts = {item.script: item for item in entries}
    result = ExposureScan(scripts)
    records = list(checkpoint["transactions"]) if checkpoint is not None else []
    lower = checkpoint["height"] + 1 if checkpoint is not None else request.start
    for record in records:
        check()
        result.accept(*unpack_transaction(record))

    def save_through(height, block_hash):
        save_progress({
            "chain": tip.chain, "height": height, "hash": block_hash,
            "transactions": records,
        })
        progress(f"Saved scan progress through block {height:,}.")

    if lower <= tip.height:
        if checkpoint is not None:
            progress(f"Refreshing blocks {lower:,}–{tip.height:,} from the saved checkpoint…")
        options = {"checkpoint": save_through} if save_progress is not None else {}
        for height, tx in node.transactions(scripts, tip, lower, check, progress, **options):
            if result.accept(height, tx):
                records.append(pack_transaction(height, tx))
    elif checkpoint is None:
        raise NodeError("The starting height is above the Bitcoin Core tip.")
    else:
        progress(f"Already scanned through block {tip.height:,}.")
    check()
    if checkpoint is not None and node.block_hash(checkpoint["height"]) != checkpoint["hash"]:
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


def describe_coverage(request, chain, height):
    if request.imported:
        receive, change = request.imported.counts
        scope = f"imported Sparrow addresses only ({receive:,} receive, {change:,} change)"
    else:
        scope = f"indices {request.first:,}–{request.last:,} per branch"
    coverage = f"{scope} on {chain}; blocks {request.start:,}–{height:,}"
    if request.start:
        coverage += f". Earlier blocks 0–{request.start - 1:,} were outside this scan"
    return coverage
