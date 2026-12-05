"""Direct, read-only connections to a private Bitcoin Core node."""

import base64
import ipaddress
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

SUPPORTED_CHAINS = {"main", "testnet3", "testnet4", "signet", "regtest"}
PRIVATE_NETWORKS = tuple(map(ipaddress.ip_network, (
    "127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16",
    "100.64.0.0/10", "::1/128", "fc00::/7", "fe80::/10",
)))

CORE_SCAN_BATCH = 25_000
CORE_STATUS_INTERVAL = 1.5
CORE_ACTIVITY_BATCH = 24
CORE_FULL_BLOCK_THRESHOLD = 4


class NodeError(Exception):
    def __init__(self, message, *, rpc_code=None, http_status=None):
        super().__init__(message)
        self.rpc_code = rpc_code
        self.http_status = http_status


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


def private_connection(address, timeout, source_address):
    last_error = None
    for family, kind, protocol, _, sockaddr in socket.getaddrinfo(*address, type=socket.SOCK_STREAM):
        ip = ipaddress.ip_address(sockaddr[0].split("%", 1)[0])
        if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
            ip = ip.ipv4_mapped
        if not any(ip in network for network in PRIVATE_NETWORKS):
            continue
        connection = socket.socket(family, kind, protocol)
        try:
            connection.settimeout(timeout)
            if source_address is not None:
                connection.bind(source_address)
            # Use the checked numeric address without resolving the hostname again.
            connection.connect(sockaddr)
        except OSError as error:
            connection.close()
            last_error = error
        else:
            return connection
    if last_error is not None:
        raise last_error
    raise NodeError("Bitcoin Core must resolve to a local or private network address.")


def checked_transaction(encoded, txid):
    raw = Reader(bytes.fromhex(encoded))
    tx = decode_transaction(raw)
    if tx.txid[::-1].hex() != txid or raw.offset != len(raw.data):
        raise NodeError("The node returned transaction data that does not match its transaction ID.")
    return tx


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
        # Keep the original hostname for HTTP Host and TLS certificate validation.
        self.connection._create_connection = private_connection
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
        if chain not in SUPPORTED_CHAINS:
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
        if not result.get("completed") or result["from_height"] != lower or result["to_height"] != upper:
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

    def candidate_blocks(self, hashes, lower, upper, check):
        blocks = []
        for block_hash in hashes:
            check()
            header = self.call("getblockheader", block_hash)
            height = header["height"]
            if header["confirmations"] < 1 or not lower <= height <= upper:
                raise NodeError("Bitcoin Core changed chains during the scan. Retry the scan.")
            blocks.append((height, block_hash, None))
        return sorted(blocks)

    def wallet_blocks(self, hashes, descriptors, lower, upper, check, progress):
        by_block = {}
        for offset in range(0, len(hashes), CORE_ACTIVITY_BATCH):
            check()
            candidates = hashes[offset:offset + CORE_ACTIVITY_BATCH]
            progress(f"Verifying candidate blocks {offset + 1:,}–{offset + len(candidates):,} of {len(hashes):,}"
                     f" · range {lower:,}–{upper:,}")
            activity = self.call("getdescriptoractivity", candidates, descriptors, False)["activity"]
            for event in activity:
                block_hash = event["blockhash"]
                height = event["height"]
                if block_hash not in candidates or not lower <= height <= upper:
                    raise NodeError("Bitcoin Core returned wallet activity outside the requested range.")
                txid = event["spend_txid"] if event["type"] == "spend" else event["txid"]
                by_block.setdefault((height, block_hash), {})[txid] = None
        return [(height, block_hash, txids) for (height, block_hash), txids in sorted(by_block.items())]

    def transactions(self, scripts, tip, start, check, progress, *, checkpoint=None):
        if tip.note:
            raise NodeError(tip.note)
        if start < self.prune_height:
            raise NodeError(f"Bitcoin Core pruned blocks below {self.prune_height:,}. Use an archival Bitcoin Core node for older history.")
        if start > tip.height:
            raise NodeError("The starting height is above the Bitcoin Core tip.")
        descriptors = [f"raw({script.hex()})" for script in scripts]
        targeted = self.supports_activity()
        covered = start - 1

        def save_through(height):
            nonlocal covered
            if checkpoint is not None and height > covered:
                block_hash = self.block_hash(height)
                if self.block_hash(tip.height) != tip.block_hash:
                    raise NodeError("Bitcoin Core changed chains during the scan. Retry the scan.")
                checkpoint(height, block_hash)
                covered = height

        for lower in range(start, tip.height + 1, CORE_SCAN_BATCH):
            check()
            upper = min(lower + CORE_SCAN_BATCH - 1, tip.height)
            verify_matches = not targeted and not self.pruned
            hashes = self.filter_range(descriptors, lower, upper, verify_matches, progress)
            if targeted:
                blocks = self.wallet_blocks(hashes, descriptors, lower, upper, check, progress)
            else:
                blocks = self.candidate_blocks(hashes, lower, upper, check)
            for height, block_hash, txids in blocks:
                save_through(height - 1)
                check()
                progress(f"Reading transactions in block {height:,} · range {lower:,}–{upper:,}")
                if txids is None or height == 0 or len(txids) >= CORE_FULL_BLOCK_THRESHOLD:
                    yield from self.block_transactions(block_hash, height, check)
                else:
                    for txid in txids:
                        check()
                        encoded = self.call("getrawtransaction", txid, False, block_hash)
                        yield height, checked_transaction(encoded, txid)
                save_through(height)
            save_through(upper)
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
