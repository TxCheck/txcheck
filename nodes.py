"""Direct, read-only connections to a user-selected Bitcoin backend."""

import base64
import hashlib
import http.client
import json
import socket
import ssl
import threading
from dataclasses import dataclass
from decimal import Decimal
from pathlib import Path

from transactions import PendingSpend, Reader, UnspentOutput, decode_transaction
from wallet import hash256

CHAINS = {
    "000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f": "main",
    "000000000933ea01ad0ee984209779baaec3ced90fa3f408719526f8d77f4943": "testnet3",
    "00000000da84f2bafbbc53dee25a72ae507ff4914b867c565be350b0da8bf043": "testnet4",
    "00000008819873e925422c1ff0f99f7cc9bbb232af63a077a380a3633bee1ef6": "signet",
    "0f9188f13cb7b2c71f2a335e3a4fc328bf5beb436012afca590b1a11466e2206": "regtest",
}

CORE_SCAN_BATCH = 25_000
CORE_STATUS_INTERVAL = 1.5
CORE_ACTIVITY_BATCH = 24
CORE_FULL_BLOCK_THRESHOLD = 4
ELECTRS_LOOKUP_TIMEOUT = 60


class NodeError(Exception):
    def __init__(self, message, *, rpc_code=None, http_status=None):
        super().__init__(message)
        self.rpc_code = rpc_code
        self.http_status = http_status


class ElectrsTimeout(NodeError):
    pass


@dataclass(frozen=True)
class Endpoint:
    host: str
    port: int
    tls: bool
    username: str = ""
    password: str = ""
    cookie: str = ""
    ca_file: str = ""

    def ssl_context(self):
        return ssl.create_default_context(cafile=self.ca_file or None)


@dataclass(frozen=True)
class ChainTip:
    chain: str
    height: int
    block_hash: str
    note: str = ""


def rpc_result(reply):
    if reply.get("error"):
        error = reply["error"]
        message = error.get("message", "Unknown error") if isinstance(error, dict) else str(error)
        raise NodeError(message[:500], rpc_code=error.get("code") if isinstance(error, dict) else None)
    if "result" not in reply:
        raise NodeError("The node returned an invalid JSON-RPC response.")
    return reply["result"]


def header_hash(encoded):
    raw = bytes.fromhex(encoded)
    if len(raw) != 80:
        raise NodeError("The node returned an invalid block header.")
    return hash256(raw)[::-1].hex()


def script_hash(script):
    return hashlib.sha256(script).digest()[::-1].hex()


def checked_transaction(encoded, txid):
    raw = Reader(bytes.fromhex(encoded))
    tx = decode_transaction(raw)
    if tx.txid[::-1].hex() != txid or raw.offset != len(raw.data):
        raise NodeError("The node returned transaction data that does not match its transaction ID.")
    return tx


class Electrs:
    def __init__(self, endpoint):
        self.endpoint = endpoint
        self.request_id = 0

    def __enter__(self):
        endpoint = self.endpoint
        try:
            self.socket = socket.create_connection((endpoint.host, endpoint.port), timeout=15)
        except (TimeoutError, socket.timeout):
            raise NodeError("electrs timed out opening the TCP connection after 15 seconds.") from None
        try:
            if endpoint.tls:
                self.socket = endpoint.ssl_context().wrap_socket(
                    self.socket, server_hostname=endpoint.host
                )
            self.stream = self.socket.makefile("rb")
            self.call("server.version", "TxCheck", "1.4")
        except (TimeoutError, socket.timeout):
            self.close()
            raise NodeError("electrs timed out during TLS negotiation after 15 seconds.") from None
        except BaseException:
            self.close()
            raise
        return self

    def close(self):
        if hasattr(self, "stream"):
            self.stream.close()
        self.socket.close()

    def __exit__(self, *_):
        self.close()

    def call(self, method, *params):
        self.request_id += 1
        request = {"jsonrpc": "2.0", "id": self.request_id, "method": method, "params": params}
        timeout = ELECTRS_LOOKUP_TIMEOUT if method in (
            "blockchain.scripthash.get_history", "blockchain.transaction.get", "blockchain.scripthash.listunspent"
        ) else 15
        self.socket.settimeout(timeout)
        try:
            self.socket.sendall(json.dumps(request).encode() + b"\n")
            while True:
                line = self.stream.readline(32 * 1024 * 1024)
                if not line.endswith(b"\n"):
                    raise NodeError("The electrs connection closed or returned an oversized response.")
                reply = json.loads(line)
                if reply.get("id") == self.request_id:
                    return rpc_result(reply)
                if reply.get("id") is not None or "method" not in reply:
                    raise NodeError("The electrs server returned an unexpected response.")
        except (TimeoutError, socket.timeout):
            raise ElectrsTimeout(f"electrs timed out waiting for {method} after {timeout} seconds.") from None

    def lookup(self, method, argument, check, on_retry=None):
        try:
            return self.call(method, argument)
        except ElectrsTimeout:
            check()
            if on_retry is not None:
                on_retry()
            self.close()
            try:
                self.__enter__()
                check()
                return self.call(method, argument)
            except (NodeError, OSError) as error:
                raise NodeError(f"{error} A reconnect and retry on the same server failed.") from error

    def tip(self):
        genesis = self.block_hash(0)
        if genesis not in CHAINS:
            raise NodeError("The electrs server reports an unsupported Bitcoin network.")
        tip = self.call("blockchain.headers.subscribe")
        return ChainTip(CHAINS[genesis], tip["height"], header_hash(tip["hex"]))

    def block_hash(self, height):
        return header_hash(self.call("blockchain.block.header", height))

    def transactions(self, scripts, tip, start, check, progress):
        if start > tip.height:
            return
        history = {}
        total = len(scripts)
        for index, script in enumerate(scripts, 1):
            check()
            label = f"script {index:,} of {total:,}"
            if index == 1 or index % 10 == 0 or index == total:
                progress(f"Reading Electrum history for {label}")
            try:
                items = self.lookup(
                    "blockchain.scripthash.get_history", script_hash(script), check,
                    lambda: progress(f"Electrum history request timed out for {label}. Reconnecting…"),
                )
            except NodeError as error:
                raise NodeError(f"Electrum history for {label}: {error}") from error
            for item in items:
                height = item["height"]
                if max(start, 1) <= height <= tip.height:
                    txid = item["tx_hash"]
                    if history.setdefault(txid, height) != height:
                        raise NodeError("Electrs reported inconsistent transaction heights. Retry the scan.")
        for index, (txid, height) in enumerate(sorted(history.items(), key=lambda pair: pair[1]), 1):
            check()
            if index == 1 or index % 10 == 0:
                progress(f"Reading electrs transaction {index:,} of {len(history):,} · block {height:,}")
            raw = self.lookup("blockchain.transaction.get", txid, check)
            yield height, checked_transaction(raw, txid)
        if self.block_hash(tip.height) != tip.block_hash:
            raise NodeError("Electrs changed chains during the scan. Retry the scan.")

    def unspent(self, candidates, tip, check):
        by_script = {}
        pending_inputs = {}
        for output in candidates:
            by_script.setdefault(output.entry.script, {})[(output.txid, output.index)] = output
        for script, known in by_script.items():
            check()
            key = script_hash(script)
            unspent = set()
            for item in self.lookup("blockchain.scripthash.listunspent", key, check):
                outpoint = item["tx_hash"], item["tx_pos"]
                output = known.get(outpoint)
                if output is not None and item["height"] == output.height:
                    unspent.add(outpoint)
                    yield UnspentOutput(output, item["value"])
            missing = known.keys() - unspent
            if not missing:
                continue
            for item in self.lookup("blockchain.scripthash.get_history", key, check):
                check()
                if item["height"] > 0:
                    continue
                txid = item["tx_hash"]
                if txid not in pending_inputs:
                    tx = checked_transaction(self.lookup("blockchain.transaction.get", txid, check), txid)
                    pending_inputs[txid] = {(entry.prev_txid[::-1].hex(), entry.prev_index) for entry in tx.inputs}
                for outpoint in missing & pending_inputs[txid]:
                    yield PendingSpend(known[outpoint])
                    missing.remove(outpoint)
                if not missing:
                    break
        if by_script and self.block_hash(tip.height) != tip.block_hash:
            raise NodeError("Electrs changed chains during the unspent-output check.")


class BitcoinCore:
    def __init__(self, endpoint, timeout=90):
        self.endpoint = endpoint
        self.timeout = timeout

    def __enter__(self):
        endpoint = self.endpoint
        if endpoint.cookie:
            auth = Path(endpoint.cookie).expanduser().read_bytes().strip()
        elif endpoint.username:
            auth = f"{endpoint.username}:{endpoint.password}".encode()
        else:
            raise NodeError("Enter the Bitcoin Core RPC username and password or choose a cookie file.")
        self.authorization = "Basic " + base64.b64encode(auth).decode("ascii")
        if endpoint.tls:
            self.connection = http.client.HTTPSConnection(
                endpoint.host, endpoint.port, timeout=self.timeout, context=endpoint.ssl_context()
            )
        else:
            self.connection = http.client.HTTPConnection(endpoint.host, endpoint.port, timeout=self.timeout)
        return self

    def __exit__(self, *_):
        self.connection.close()

    def call(self, method, *params):
        request = json.dumps({"jsonrpc": "1.0", "id": "txcheck", "method": method, "params": params})
        long_scan = method == "scanblocks" and params[:1] == ("start",)
        timeout = 600 if long_scan else self.timeout
        try:
            if self.connection.sock is not None:
                self.connection.sock.settimeout(self.timeout)
            self.connection.request("POST", "/", request, {
                "Authorization": self.authorization, "Content-Type": "application/json"
            })
            self.connection.sock.settimeout(timeout)
            response = self.connection.getresponse()
            data = response.read()
        except (TimeoutError, socket.timeout):
            raise NodeError(f"Bitcoin Core timed out during {method}. Response timeout is {timeout} seconds.") from None
        if response.status in (401, 403):
            raise NodeError(
                f"Bitcoin Core denied RPC access (HTTP {response.status}). Check credentials and rpcallowip.",
                http_status=response.status,
            )
        if response.status not in (200, 400, 404, 500):
            raise NodeError(f"Bitcoin Core RPC returned HTTP {response.status}.")
        return rpc_result(json.loads(data, parse_float=Decimal))

    def tip(self):
        info = self.call("getblockchaininfo")
        index = self.call("getindexinfo").get("basic block filter index")
        if index is None:
            note = "Enable blockfilterindex=1 in Bitcoin Core to scan."
        elif not index["synced"] or index["best_block_height"] < info["blocks"]:
            note = "The block filter index is catching up."
        elif info["initialblockdownload"]:
            note = "Bitcoin Core is still syncing."
        else:
            note = ""
        chain = "testnet3" if info["chain"] == "test" else info["chain"]
        if chain not in CHAINS.values():
            raise NodeError("Bitcoin Core reports an unsupported Bitcoin network.")
        self.prune_height = info["pruneheight"] if info["pruned"] else 0
        self.pruned = info["pruned"]
        return ChainTip(chain, info["blocks"], info["bestblockhash"], note)

    def block_hash(self, height):
        return self.call("getblockhash", height)

    def supports_activity(self):
        if self.pruned:
            return False
        try:
            self.call("getdescriptoractivity", [], [], False)
        except NodeError as error:
            if error.rpc_code == -32601 or error.http_status == 403:
                return False
            raise
        return True

    def watch_filter_scan(self, lower, upper, progress, finished):
        try:
            with BitcoinCore(self.endpoint, timeout=3) as monitor:
                last_height = None
                while not finished.wait(CORE_STATUS_INTERVAL):
                    status = monitor.call("scanblocks", "status")
                    height = status.get("current_height") if isinstance(status, dict) else None
                    if isinstance(height, int) and lower <= height <= upper and height != last_height:
                        if finished.is_set():
                            return
                        progress(f"Filters {lower:,}–{upper:,} · Core reported block {height:,}")
                        last_height = height
        except (NodeError, OSError, ValueError, http.client.HTTPException):
            pass  # The scan can complete even when status polling is unavailable.

    def filter_range(self, descriptors, lower, upper, verify_matches, progress):
        progress(f"Checking Bitcoin Core block filters {lower:,}–{upper:,}")
        finished = threading.Event()
        monitor = threading.Thread(
            target=self.watch_filter_scan, args=(lower, upper, progress, finished), daemon=True
        )
        monitor.start()
        try:
            result = self.call(
                "scanblocks", "start", descriptors, lower, upper, "basic",
                {"filter_false_positives": verify_matches},
            )
        except NodeError as error:
            raise NodeError(f"Blocks {lower:,}–{upper:,}: {error}") from error
        finally:
            finished.set()
            monitor.join()
        if not result.get("completed", True) or result["from_height"] != lower or result["to_height"] != upper:
            raise NodeError("Bitcoin Core stopped before completing the requested block range.")
        return result["relevant_blocks"]

    def block_transactions(self, block_hash, height, check):
        block = Reader(bytes.fromhex(self.call("getblock", block_hash, 0)))
        if hash256(block.take(80))[::-1].hex() != block_hash:
            raise NodeError("Bitcoin Core returned block data with an unexpected header.")
        for _ in range(block.compact()):
            check()
            yield height, decode_transaction(block)
        if block.offset != len(block.data):
            raise NodeError("Bitcoin Core returned block data with trailing bytes.")

    def read_candidate_blocks(self, hashes, lower, upper, check, progress):
        for block_hash in hashes:
            check()
            header = self.call("getblockheader", block_hash)
            height = header["height"]
            if header["confirmations"] < 1 or not lower <= height <= upper:
                raise NodeError("Bitcoin Core changed chains during the scan. Retry the scan.")
            progress(f"Reading block {height:,} · range {lower:,}–{upper:,}")
            yield from self.block_transactions(block_hash, height, check)

    def read_wallet_transactions(self, hashes, descriptors, lower, upper, check, progress):
        for offset in range(0, len(hashes), CORE_ACTIVITY_BATCH):
            check()
            candidates = hashes[offset:offset + CORE_ACTIVITY_BATCH]
            progress(f"Verifying candidate blocks {offset + 1:,}–{offset + len(candidates):,} of {len(hashes):,}"
                     f" · range {lower:,}–{upper:,}")
            activity = self.call("getdescriptoractivity", candidates, descriptors, False)["activity"]
            by_block = {}
            for event in activity:
                block_hash = event["blockhash"]
                height = event["height"]
                if block_hash not in candidates or not lower <= height <= upper:
                    raise NodeError("Bitcoin Core returned wallet activity outside the requested range.")
                txid = event["spend_txid"] if event["type"] == "spend" else event["txid"]
                by_block.setdefault((height, block_hash), {})[txid] = None

            for (height, block_hash), txids in sorted(by_block.items()):
                check()
                progress(f"Reading transactions in block {height:,} · range {lower:,}–{upper:,}")
                if height == 0 or len(txids) >= CORE_FULL_BLOCK_THRESHOLD:
                    yield from self.block_transactions(block_hash, height, check)
                else:
                    for txid in txids:
                        check()
                        encoded = self.call("getrawtransaction", txid, False, block_hash)
                        yield height, checked_transaction(encoded, txid)

    def transactions(self, scripts, tip, start, check, progress):
        if tip.note:
            raise NodeError(tip.note)
        if start < self.prune_height:
            raise NodeError(f"Bitcoin Core pruned blocks below {self.prune_height:,}. Use electrs or an archival node for older history.")
        if start > tip.height:
            raise NodeError("The starting height is above the Bitcoin Core tip.")
        descriptors = [f"raw({script.hex()})" for script in scripts]
        targeted = self.supports_activity()
        for lower in range(start, tip.height + 1, CORE_SCAN_BATCH):
            check()
            upper = min(lower + CORE_SCAN_BATCH - 1, tip.height)
            verify_matches = not targeted and not self.pruned
            hashes = self.filter_range(descriptors, lower, upper, verify_matches, progress)
            check()
            if targeted:
                yield from self.read_wallet_transactions(hashes, descriptors, lower, upper, check, progress)
            else:
                yield from self.read_candidate_blocks(hashes, lower, upper, check, progress)
        if self.block_hash(tip.height) != tip.block_hash:
            raise NodeError("Bitcoin Core changed chains during the scan. Retry the scan.")

    def unspent(self, candidates, tip, check):
        for output in candidates:
            check()
            coin = self.call("gettxout", output.txid, output.index, True)
            if coin is not None and coin["confirmations"] > 0:
                if coin["scriptPubKey"]["hex"] != output.entry.script.hex():
                    raise NodeError("Bitcoin Core returned a different script for a matched output.")
                yield UnspentOutput(output, int(coin["value"] * 100_000_000))
            elif coin is None:
                confirmed_coin = self.call("gettxout", output.txid, output.index, False)
                if confirmed_coin is not None:
                    if confirmed_coin["scriptPubKey"]["hex"] != output.entry.script.hex():
                        raise NodeError("Bitcoin Core returned a different script for a matched output.")
                    yield PendingSpend(output)
        if candidates and self.block_hash(tip.height) != tip.block_hash:
            raise NodeError("Bitcoin Core changed chains during the unspent-output check.")
