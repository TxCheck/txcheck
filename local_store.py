"""Encrypted Windows storage and an in-memory source-mode fallback."""

import ctypes
import hashlib
import json
import os
import tempfile
from contextlib import contextmanager, nullcontext
from copy import deepcopy
from ctypes import wintypes
from pathlib import Path


class DataBlob(ctypes.Structure):
    _fields_ = [("size", wintypes.DWORD), ("data", ctypes.POINTER(ctypes.c_ubyte))]


def protect(data, decrypt=False):
    if os.name != "nt":
        raise OSError("Saved settings and history require Windows.")
    source = (ctypes.c_ubyte * len(data)).from_buffer_copy(data)
    input_blob = DataBlob(len(data), source)
    output_blob = DataBlob()
    crypt = ctypes.WinDLL("crypt32", use_last_error=True)
    operation = crypt.CryptUnprotectData if decrypt else crypt.CryptProtectData
    operation.argtypes = [
        ctypes.POINTER(DataBlob), ctypes.c_void_p, ctypes.POINTER(DataBlob),
        ctypes.c_void_p, ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(DataBlob),
    ]
    operation.restype = wintypes.BOOL
    if not operation(ctypes.byref(input_blob), None, None, None, None, 1, ctypes.byref(output_blob)):
        raise ctypes.WinError(ctypes.get_last_error())
    local_free = ctypes.WinDLL("kernel32").LocalFree
    local_free.argtypes = [ctypes.c_void_p]
    local_free.restype = ctypes.c_void_p
    try:
        return ctypes.string_at(output_blob.data, output_blob.size)
    finally:
        local_free(output_blob.data)


class LocalStore:
    persistent = True

    def __init__(self, directory=None):
        self.directory = Path(directory) if directory is not None else (
            Path(os.environ.get("LOCALAPPDATA") or Path.home() / "AppData" / "Local") / "TxCheck"
        )

    def read(self, filename):
        try:
            encrypted = (self.directory / filename).read_bytes()
        except FileNotFoundError:
            return None
        contents = json.loads(protect(encrypted, decrypt=True))
        if not isinstance(contents, dict) or contents.get("version") != 1:
            raise ValueError("Saved TxCheck data uses an unrecognized format.")
        return contents["data"]

    def write(self, filename, data):
        payload = json.dumps({"version": 1, "data": data}, separators=(",", ":")).encode()
        encrypted = protect(payload)
        self.directory.mkdir(parents=True, exist_ok=True)
        with tempfile.NamedTemporaryFile(dir=self.directory, delete=False) as temp:
            source = Path(temp.name)
        try:
            with source.open("wb") as handle:
                handle.write(encrypted)
                handle.flush()
                os.fsync(handle.fileno())
            source.replace(self.directory / filename)
        finally:
            source.unlink(missing_ok=True)

    @contextmanager
    def scan_lock(self, filename):
        import msvcrt

        self.directory.mkdir(parents=True, exist_ok=True)
        with (self.directory / (filename + ".lock")).open("a+b") as handle:
            handle.seek(0)
            try:
                msvcrt.locking(handle.fileno(), msvcrt.LK_NBLCK, 1)
            except OSError as error:
                raise OSError("Another TxCheck window may already be scanning this wallet and range.") from error
            try:
                yield
            finally:
                msvcrt.locking(handle.fileno(), msvcrt.LK_UNLCK, 1)


class SessionStore:
    persistent = False

    def __init__(self):
        self.entries = {}

    def read(self, filename):
        return deepcopy(self.entries.get(filename))

    def write(self, filename, data):
        self.entries[filename] = deepcopy(data)

    def scan_lock(self, filename):
        return nullcontext()


def default_store():
    return LocalStore() if os.name == "nt" else SessionStore()


def history_filename(encoded_key, endpoint, profiles, first, last, start):
    scope = (
        encoded_key, "core", endpoint.host.casefold(), endpoint.port,
        endpoint.tls, profiles, first, last, start,
    )
    fingerprint = hashlib.sha256(json.dumps(scope, separators=(",", ":")).encode()).hexdigest()
    return f"scan-{fingerprint}.bin"
