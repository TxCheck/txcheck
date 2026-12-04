import hashlib
import json
import os
import socket
import socketserver
import tempfile
import threading
import unittest
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest.mock import patch

from local_store import LocalStore, SessionStore, history_filename
from nodes import BitcoinCore, ChainTip, Electrs, ElectrsTimeout, Endpoint, NodeError, header_hash
from remediation import CheckedReview, guidance
from transactions import ExposureScan, FundingOutput, PendingSpend, Reader, UnspentOutput, decode_transaction
from wallet import LEGACY, NATIVE, NESTED, P2PK, TAPROOT, address_for, derive_scripts, hash256, read_account
from wallet_scan import ScanRequest, saved_exposures, scan_history

# Public account vectors from BIP84 and BIP86.
ZPUB = "zpub6rFR7y4Q2AijBEqTUquhVz398htDFrtymD9xYYfG1m4wAcvPhXNfE3EfH1r1ADqtfSdVCToUG868RvUUkgDKf31mGDtKsAYz2oz2AGutZYs"
XPUB = "xpub6BgBgsespWvERF3LHQu6CnqdvfEvtMcQjYrcRzx53QJjSxarj2afYWcLteoGVky7D3UKDP9QyrLprQ3VCECoY49yfdDEHGCtMMj92pReUsQ"
MAIN_GENESIS = (
    "01000000" + "00" * 32 +
    "3ba3edfd7a7b12b27ac72c3e67768f617fc81bc3888a51323a9fb8aa4b1e5e4a"
    "29ab5f49ffff001d1dac2b7c"
)
HEADER = bytes(range(80))
BLOCK_HASH = header_hash(HEADER.hex())


def no_op(*_):
    pass


def scripts(encoded=ZPUB, profiles=(NATIVE,)):
    account, _ = read_account(encoded)
    return {entry.script: entry for entry in derive_scripts(account, profiles, 0, 0, no_op)}


def varbytes(data):
    return bytes((len(data),)) + data


def serialize(prevout, script, output, witness=()):
    version = b"\x02\0\0\0"
    body = b"\x01" + prevout + varbytes(script) + b"\xff" * 4
    body += b"\x01" + (1000).to_bytes(8, "little") + varbytes(output)
    locktime = bytes(4)
    raw = version + body + locktime
    txid = hash256(raw)[::-1].hex()
    if witness:
        raw = version + b"\0\x01" + body + bytes((len(witness),))
        raw += b"".join(map(varbytes, witness)) + locktime
    return raw, txid


def sample(entry):
    funding, funding_id = serialize(bytes(32) + b"\xff" * 4, b"\x01\x00", entry.script)
    prevout = bytes.fromhex(funding_id)[::-1] + bytes(4)
    unlocking = b""
    witness = ()
    if entry.profile == LEGACY:
        unlocking = varbytes(b"signature") + varbytes(entry.key)
    elif entry.profile in (NATIVE, NESTED):
        witness = (b"signature", entry.key)
    spend, spend_id = serialize(prevout, unlocking, b"\x51", witness)
    return funding, funding_id, spend, spend_id


@contextmanager
def serve(server):
    with server:
        thread = threading.Thread(target=server.serve_forever)
        thread.start()
        try:
            yield server.server_address[1]
        finally:
            server.shutdown()
            thread.join()


class ElectrumHandler(socketserver.StreamRequestHandler):
    def handle(self):
        for line in self.rfile:
            request = json.loads(line)
            result = self.server.reply(request["method"], request["params"])
            self.wfile.write(json.dumps({"id": request["id"], "result": result}).encode() + b"\n")


class CoreHandler(BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def do_POST(self):
        request = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        if self.headers.get("Authorization") != "Basic dTpw":
            self.send_error(401)
            return
        try:
            result = self.server.reply(request["method"], request["params"])
            error = None
        except NodeError as rpc_error:
            result = None
            error = {"code": rpc_error.rpc_code, "message": str(rpc_error)}
        body = json.dumps({"result": result, "error": error, "id": request["id"]}).encode()
        self.send_response(200 if error is None else 500)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def electrs_fixture(with_reuse=False):
    derived = scripts()
    entry = next(iter(derived.values()))
    funding, funding_id, spend, spend_id = sample(entry)
    script_hash = hashlib.sha256(entry.script).digest()[::-1].hex()
    history = [{"height": 2, "tx_hash": spend_id}, {"height": 1, "tx_hash": funding_id}]
    unspent = []
    safe_history = []
    safe_unspent = []
    safe_entry = next(item for item in derived.values() if item.profile == NATIVE and item.path == "1/0")
    safe_hash = hashlib.sha256(safe_entry.script).digest()[::-1].hex()
    transactions = {funding_id: funding.hex(), spend_id: spend.hex()}
    if with_reuse:
        for value in (1, 2, 3):
            raw, txid = serialize(bytes((value,)) * 36, b"", entry.script)
            transactions[txid] = raw.hex()
            history.append({"height": 2, "tx_hash": txid})
            if value != 3:
                unspent.append({"height": 2, "tx_hash": txid, "tx_pos": 0, "value": 1000})
        pending, pending_id = serialize(bytes.fromhex(txid)[::-1] + bytes(4), b"", b"\x51",
                                        witness=(b"signature", entry.key))
        transactions[pending_id] = pending.hex()
        history.append({"height": 0, "tx_hash": pending_id})
        raw, txid = serialize(bytes((4,)) * 36, b"", safe_entry.script)
        transactions[txid] = raw.hex()
        safe_history.append({"height": 2, "tx_hash": txid})
        safe_unspent.append({"height": 2, "tx_hash": txid, "tx_pos": 0, "value": 1000})
    server = socketserver.TCPServer(("127.0.0.1", 0), ElectrumHandler)

    def reply(method, params):
        return {
            "server.version": lambda: ["fixture", "1.4"],
            "blockchain.block.header": lambda: MAIN_GENESIS if params[0] == 0 else HEADER.hex(),
            "blockchain.headers.subscribe": lambda: {"height": 2, "hex": HEADER.hex()},
            "blockchain.scripthash.get_history": lambda: {script_hash: history, safe_hash: safe_history}.get(params[0], []),
            "blockchain.transaction.get": lambda: transactions[params[0]],
            "blockchain.scripthash.listunspent": lambda: {script_hash: unspent, safe_hash: safe_unspent}.get(params[0], []),
        }[method]()

    server.reply = reply
    return server, derived, spend_id


def core_fixture(with_reuse=False, targeted=False):
    derived = scripts()
    entry = next(iter(derived.values()))
    funding, funding_id, spend, spend_id = sample(entry)
    transactions = [funding, spend]
    unspent = {}
    pending = {}
    if with_reuse:
        for value in (1, 2, 3):
            raw, txid = serialize(bytes((value,)) * 36, b"", entry.script)
            transactions.append(raw)
            if value != 3:
                unspent[(txid, 0)] = entry.script.hex()
            else:
                pending[(txid, 0)] = entry.script.hex()
        safe_entry = next(item for item in derived.values() if item.profile == NATIVE and item.path == "1/0")
        raw, txid = serialize(bytes((4,)) * 36, b"", safe_entry.script)
        transactions.append(raw)
        unspent[(txid, 0)] = safe_entry.script.hex()
    block = HEADER + bytes((len(transactions),)) + b"".join(transactions)
    server = ThreadingHTTPServer(("127.0.0.1", 0), CoreHandler)
    false_positive = "12" * 32

    def descriptor_activity(hashes, _descriptors, include_mempool):
        if not targeted:
            raise NodeError("Method not found", rpc_code=-32601)
        if not hashes:
            return {"activity": []}
        assert hashes == [false_positive, BLOCK_HASH]
        assert include_mempool is False
        return {"activity": [
            {"type": "receive", "blockhash": BLOCK_HASH, "height": 2, "txid": funding_id},
            {"type": "spend", "blockhash": BLOCK_HASH, "height": 2, "spend_txid": spend_id},
        ]}

    def gettxout(txid, index, include_mempool):
        outpoint = txid, index
        script = unspent.get(outpoint)
        if not include_mempool and script is None:
            script = pending.get(outpoint)
        if script is not None:
            return {"confirmations": 1, "value": 0.00001, "scriptPubKey": {"hex": script}}
        return None

    def reply(method, params):
        return {
            "getblockchaininfo": lambda: {
                "chain": "main", "blocks": 2, "bestblockhash": BLOCK_HASH,
                "pruned": False, "initialblockdownload": False,
            },
            "getindexinfo": lambda: {"basic block filter index": {"synced": True, "best_block_height": 2}},
            "scanblocks": lambda: {
                "completed": True, "from_height": params[2], "to_height": params[3],
                "relevant_blocks": ([false_positive, BLOCK_HASH] if targeted else [BLOCK_HASH])
                if f"raw({entry.script.hex()})" in params[1] else [],
            },
            "getdescriptoractivity": lambda: descriptor_activity(*params),
            "getrawtransaction": lambda: {funding_id: funding.hex(), spend_id: spend.hex()}[params[0]],
            "getblockheader": lambda: {"height": 2, "confirmations": 1},
            "getblock": lambda: block.hex(),
            "getblockhash": lambda: BLOCK_HASH,
            "gettxout": lambda: gettxout(*params),
        }[method]()

    server.reply = reply
    return server, derived, spend_id


class TxCheckTest(unittest.TestCase):
    def test_derivation_vectors(self):
        native = {item.path: item.key.hex() for item in scripts().values() if item.profile == NATIVE}
        self.assertEqual(native["0/0"], "0330d54fd0dd420a6e5f8d3624f5f3482cae350f79d5f0753bf5beef9c2d91af3c")
        self.assertEqual(native["1/0"], "03025324888e429ab8e3dbaf1f7802648b9cd01e9b418485c5fa4c1b9b5700e1a6")
        self.assertIn(bytes.fromhex("5120a60869f0dbcf1dc659c9cecbaf8050135ea9e8cdc487053f1dc6880949dc684c"),
                      scripts(XPUB, (TAPROOT,)))
        with self.assertRaisesRegex(ValueError, "checksum"):
            read_account(ZPUB[:-1] + "1")

    def test_addresses_from_published_output_vectors(self):
        expected = {
            NATIVE: "bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu",
            TAPROOT: "bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr",
        }
        for profile, key in ((NATIVE, ZPUB), (TAPROOT, XPUB)):
            entry = next(item for item in scripts(key, (profile,)).values() if item.profile == profile)
            self.assertEqual(address_for(entry, "main"), expected[profile])
            self.assertTrue(address_for(entry, "regtest").startswith("bcrt1"))
        test_script = bytes.fromhex("76a914" + "00" * 20 + "88ac")
        entry = type(entry)(test_script, b"", "0/0", LEGACY)
        self.assertEqual(address_for(entry, "main"), "1111111111111111111114oLvT2")

    def test_output_and_input_exposures(self):
        derived = scripts(XPUB, (LEGACY, NATIVE, NESTED, TAPROOT))
        for profile in (LEGACY, NATIVE, NESTED, TAPROOT, P2PK):
            with self.subTest(profile=profile):
                entry = next(item for item in derived.values() if item.profile == profile)
                funding, funding_id, spend, spend_id = sample(entry)
                result = ExposureScan(derived)
                result.accept(2, decode_transaction(Reader(spend)))
                result.accept(1, decode_transaction(Reader(funding)))
                row, = result.finish()
                is_output = profile in (TAPROOT, P2PK)
                self.assertEqual(row.txid, funding_id if is_output else spend_id)
                self.assertEqual(row.location, "Output 0" if is_output else "Input 0")
                self.assertEqual(row.public_key, entry.script[2:].hex() if profile == TAPROOT else entry.key.hex())

    def test_hash_only_receipt_and_unrelated_spend_are_not_exposures(self):
        derived = scripts()
        entry = next(iter(derived.values()))
        funding, _, _, _ = sample(entry)
        unrelated, _ = serialize(bytes(36), b"", b"\x51", witness=(entry.key,))
        result = ExposureScan(derived)
        result.accept(1, decode_transaction(Reader(funding)))
        result.accept(2, decode_transaction(Reader(unrelated)))
        self.assertEqual(result.finish(), [])

    def test_both_node_transports(self):
        for fixture, backend in ((electrs_fixture, Electrs), (core_fixture, BitcoinCore)):
            with self.subTest(backend=backend.__name__):
                server, derived, spend_id = fixture()
                result = ExposureScan(derived)
                with serve(server) as port, backend(Endpoint("127.0.0.1", port, False, "u", "p")) as node:
                    tip = node.tip()
                    self.assertEqual((tip.chain, tip.height, tip.note), ("main", 2, ""))
                    for height, tx in node.transactions(derived, tip, 0, no_op, no_op):
                        result.accept(height, tx)
                row, = result.finish()
                self.assertEqual((row.txid, row.height), (spend_id, 2))

    def test_both_backends_check_funded_reused_keys_and_exclude_spent_outputs(self):
        for fixture, backend in ((electrs_fixture, Electrs), (core_fixture, BitcoinCore)):
            with self.subTest(backend=backend.__name__):
                server, derived, _ = fixture(with_reuse=True)
                result = ExposureScan(derived)
                with serve(server) as port, backend(Endpoint("127.0.0.1", port, False, "u", "p")) as node:
                    tip = node.tip()
                    for height, tx in node.transactions(derived, tip, 0, no_op, no_op):
                        result.accept(height, tx)
                    exposures = result.finish()
                    candidates = result.unspent_candidates(exposures)
                    self.assertEqual(len(candidates), 3)
                    self.assertTrue(all(output.entry.path == "0/0" for output in candidates))
                    coins = list(node.unspent(candidates, tip, no_op))
                self.assertEqual(sum(isinstance(coin, UnspentOutput) for coin in coins), 2)
                self.assertEqual(sum(isinstance(coin, PendingSpend) for coin in coins), 1)
                review = guidance(exposures, coins, tip)
                self.assertIn("2 confirmed UTXOs", review.summary)
                self.assertIn("One transaction can spend all 2 available outputs", review.instructions)
                self.assertIn("Use separate transactions", review.instructions)
                self.assertEqual([row.exposure for row in review.outputs],
                                 ["Exposed by a spend", "Exposed by a spend"])
                self.assertEqual({row.sats for row in review.outputs}, {1000})
                self.assertTrue(all(row.address.startswith("bc1q") for row in review.outputs))
                state, = review.resolutions
                self.assertEqual((state.label, state.unspent, state.pending), ("Unspent funds", 2, 1))

    def test_guidance_for_one_no_outputs_and_immature_coinbase(self):
        derived = scripts(XPUB, (TAPROOT,))
        entry = next(iter(derived.values()))
        result = ExposureScan(derived)
        funding, txid, _, _ = sample(entry)
        result.accept(1, decode_transaction(Reader(funding)))
        exposures = result.finish()
        coin = UnspentOutput(FundingOutput(txid, 0, 1, False, entry), 1000)
        immature = UnspentOutput(FundingOutput(txid, 1, 1, True, entry), 1000)
        tip = ChainTip("main", 2, BLOCK_HASH)
        review = guidance(exposures, [coin, immature], tip)
        self.assertEqual(review.outputs[0].exposure, "Public by design")
        self.assertEqual(review.outputs[1].maturity_height, 100)
        self.assertIn("in one transaction", review.instructions)
        self.assertIn("still immature", review.summary)
        self.assertIn("No confirmed UTXOs with exposed keys", guidance(exposures, [], tip).summary)
        self.assertIn("check failed", guidance(exposures, [], tip, "RPC unavailable.").summary)

    def test_review_snapshots_preserve_exposed_outpoints_and_empty_checks(self):
        entry = next(iter(scripts().values()))
        coin = UnspentOutput(FundingOutput("a" * 64, 3, 1, False, entry), 10_000)
        tip = ChainTip("main", 2, BLOCK_HASH)
        for outputs in ([coin], []):
            checked = CheckedReview.now(guidance([], outputs, tip), tip.height)
            snapshot = json.loads(json.dumps({"utxo_review": checked.record()}))
            self.assertEqual(CheckedReview.from_snapshot(snapshot), checked)
        self.assertIsNone(CheckedReview.from_snapshot({"exposures": []}))

    def test_history_resolution_remains_pending_until_no_outputs_are_left(self):
        derived = scripts()
        entry = next(iter(derived.values()))
        result = ExposureScan(derived)
        funding, _, spend, _ = sample(entry)
        result.accept(1, decode_transaction(Reader(funding)))
        result.accept(2, decode_transaction(Reader(spend)))
        exposures = result.finish()
        reused = FundingOutput("ab" * 32, 0, 1, False, entry)
        tip = ChainTip("main", 2, BLOCK_HASH)
        for coins, status in (([UnspentOutput(reused, 1000)], "Unspent funds"),
                              ([PendingSpend(reused)], "Spend pending"), ([], "Resolved")):
            review = guidance(exposures, coins, tip)
            checked = CheckedReview.now(review, tip.height)
            snapshot = json.loads(json.dumps({"utxo_review": checked.record()}))
            state, = CheckedReview.from_snapshot(snapshot).review.resolutions
            self.assertEqual(state.label, status)
        failed = guidance(exposures, [], tip, error="RPC unavailable.")
        self.assertEqual(failed.resolutions, ())

    def test_refresh_resumes_and_matches_an_old_funding_output(self):
        derived = scripts()
        funding, _, spend, spend_id = sample(next(iter(derived.values())))
        rows = [(1, decode_transaction(Reader(funding))), (2, decode_transaction(Reader(spend)))]
        starts = []
        hashes = {1: "old-tip", 2: "new-tip"}

        class Node:
            def block_hash(self, height):
                return hashes[height]

            def transactions(self, _, tip, start, check, progress):
                starts.append(start)
                return (row for row in rows if start <= row[0] <= tip.height)

        node = Node()
        account, _ = read_account(ZPUB)
        request = ScanRequest(account, True, (NATIVE,), 0, 0, 0, "test")

        first_tip = ChainTip("main", 1, hashes[1])
        _, exposures, saved, advanced = scan_history(node, first_tip, request, None, True, no_op, no_op)
        self.assertEqual(exposures, [])
        self.assertTrue(advanced)
        tip = ChainTip("main", 2, hashes[2])
        _, exposures, updated, advanced = scan_history(node, tip, request, saved, True, no_op, no_op)
        self.assertEqual(starts, [0, 2])
        self.assertEqual(exposures[0].txid, spend_id)
        self.assertEqual(exposures, saved_exposures(updated))
        self.assertEqual(len(updated["transactions"]), 2)
        self.assertTrue(advanced)

        _, exposures, _, advanced = scan_history(node, tip, request, updated, True, no_op, no_op)
        self.assertEqual(starts, [0, 2])
        self.assertFalse(advanced)
        with self.assertRaisesRegex(NodeError, "saved checkpoint"):
            scan_history(node, first_tip, request, updated, True, no_op, no_op)
        hashes[2] = "reorg"
        rows.pop()
        tip = ChainTip("main", 2, hashes[2])
        _, exposures, rebuilt, advanced = scan_history(node, tip, request, updated, True, no_op, no_op)
        self.assertEqual(starts, [0, 2, 0])
        self.assertEqual(exposures, [])
        self.assertEqual(rebuilt["hash"], "reorg")
        self.assertTrue(advanced)

    def test_electrs_refresh_requests_only_new_raw_transactions(self):
        server, derived, spend_id = electrs_fixture()
        reply = server.reply
        requested = []

        def count(method, params):
            if method == "blockchain.transaction.get":
                requested.append(params[0])
            return reply(method, params)

        server.reply = count
        with serve(server) as port, Electrs(Endpoint("127.0.0.1", port, False)) as node:
            tip = node.tip()
            transactions = list(node.transactions(derived, tip, 2, no_op, no_op))
        self.assertEqual(requested, [spend_id])
        self.assertEqual(len(transactions), 1)

    @unittest.skipUnless(os.name == "nt", "Windows DPAPI")
    def test_protected_settings(self):
        with tempfile.TemporaryDirectory() as directory:
            store = LocalStore(directory)
            filename = "settings.bin"
            self.assertIsNone(store.read(filename))
            store.write(filename, {"key": ZPUB, "password": "example secret"})
            encrypted = (Path(directory) / filename).read_bytes()
            self.assertNotIn(ZPUB.encode(), encrypted)
            self.assertNotIn(b"example secret", encrypted)
            self.assertEqual(LocalStore(directory).read(filename)["key"], ZPUB)
            store.write(filename, {"key": ZPUB})
            self.assertEqual(LocalStore(directory).read(filename), {"key": ZPUB})

    def test_session_storage_is_local_to_one_launch(self):
        store = SessionStore()
        settings = {"wallet": [ZPUB]}
        store.write("settings.bin", settings)
        settings["wallet"].clear()
        saved = store.read("settings.bin")
        self.assertEqual(saved["wallet"], [ZPUB])
        saved["wallet"].clear()
        self.assertEqual(store.read("settings.bin")["wallet"], [ZPUB])
        self.assertIsNone(SessionStore().read("settings.bin"))

    def test_cache_scope(self):
        endpoint = Endpoint("127.0.0.1", 50001, False)
        name = history_filename(ZPUB, endpoint, False, (NATIVE,), 0, 99, 0)
        self.assertNotEqual(name, history_filename(ZPUB, endpoint, False, (NATIVE,), 0, 199, 0))
        self.assertNotEqual(name, history_filename(ZPUB, endpoint, True, (NATIVE,), 0, 99, 0))

    def test_timeout_explains_which_node_request_failed(self):
        endpoint = Endpoint("127.0.0.1", 8332, False, "u", "p")
        with BitcoinCore(endpoint) as core:
            with patch.object(core.connection, "request", side_effect=socket.timeout):
                with self.assertRaisesRegex(NodeError, "Bitcoin Core timed out during scanblocks"):
                    core.call("scanblocks")
        electrs = Electrs(Endpoint("127.0.0.1", 50001, False))
        with patch.object(electrs, "socket", create=True) as connection:
            connection.sendall.side_effect = socket.timeout
            with self.assertRaisesRegex(NodeError, "get_history after 60 seconds"):
                electrs.call("blockchain.scripthash.get_history")

    def test_electrs_retries_the_stalled_lookup_on_the_same_client(self):
        client = Electrs(Endpoint("127.0.0.1", 50001, False))
        method = "blockchain.scripthash.get_history"
        script_hash = "ab" * 32
        answer = [{"height": 2, "tx_hash": "cd" * 32}]
        notices = []
        with patch.object(client, "close") as close, patch.object(client, "__enter__") as reconnect:
            with patch.object(client, "call", side_effect=[ElectrsTimeout("timeout"), answer]) as call:
                result = client.lookup(method, script_hash, no_op, lambda: notices.append("retry"))
            close.assert_called_once()
            reconnect.assert_called_once()
        self.assertEqual(result, answer)
        self.assertEqual(notices, ["retry"])
        self.assertEqual([entry.args for entry in call.call_args_list], [(method, script_hash)] * 2)

    def test_core_targeted_fetch_and_height_progress(self):
        for targeted in (True, False):
            with self.subTest(targeted=targeted):
                self.check_core_fetch_and_progress(targeted)

    def check_core_fetch_and_progress(self, targeted):
        server, derived, spend_id = core_fixture(targeted=targeted)
        reply = server.reply
        polled = threading.Event()
        progress = []
        methods = []

        def report(message):
            progress.append(message)
            if "Core reported block" in message:
                polled.set()

        def track(method, params):
            methods.append((method, params))
            if method == "scanblocks":
                if params[0] == "status":
                    return {"current_height": 1}
                if not polled.wait(2):
                    raise NodeError("Fixture did not receive progress")
            return reply(method, params)

        server.reply = track
        with patch("nodes.CORE_STATUS_INTERVAL", 0.01), serve(server) as port:
            with BitcoinCore(Endpoint("127.0.0.1", port, False, "u", "p")) as node:
                tip = node.tip()
                result = ExposureScan(derived)
                for height, tx in node.transactions(derived, tip, 0, no_op, report):
                    result.accept(height, tx)
        row, = result.finish()
        self.assertEqual(row.txid, spend_id)
        self.assertTrue(any("Core reported block 1" in message for message in progress))
        self.assertTrue(any("block 2" in message and "range 0–2" in message for message in progress))
        scan_request, = [params for method, params in methods if method == "scanblocks" and params[0] == "start"]
        self.assertEqual(scan_request[-1], {"filter_false_positives": not targeted})
        self.assertEqual(sum(method == "getrawtransaction" for method, _ in methods), 2 if targeted else 0)
        self.assertEqual(sum(method == "getblock" for method, _ in methods), 0 if targeted else 1)


if __name__ == "__main__":
    unittest.main()
