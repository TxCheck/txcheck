"""TxCheck desktop application. Run with python app.py."""

import csv
import http.client
import ipaddress
import queue
import ssl
import threading
import tkinter as tk
from contextlib import nullcontext
from dataclasses import dataclass, field
from tkinter import filedialog, messagebox, ttk
from typing import Optional

from local_store import default_store, history_filename
from nodes import BitcoinCore, Endpoint, NodeError
from remediation import CheckedReview, guidance
from sparrow import read_addresses
from transactions import exposure_key
from ui_theme import THEME_CHOICES, apply_theme, attach_tooltip, palette_for, style_menu, text_panel
from wallet import AUTO, PROFILES, read_account, select_profiles
from wallet_scan import ScanRequest, describe_coverage, saved_exposures, scan_history


class Cancelled(Exception):
    pass


NODE_ERRORS = (NodeError, OSError, ValueError, http.client.HTTPException)
RESPONSE_ERRORS = (AttributeError, KeyError, TypeError)
ADDRESS_RANGE_HELP = (
    "0–99 checks 100 receiving and 100 change addresses.\n\n"
    "In Sparrow, open Addresses. If needed, turn off Hide Empty Used Addresses under View → Bitcoin Addresses.\n\n"
    "Scroll to the last used address in Receive Addresses and in Change Addresses. Look for transaction history, "
    "including addresses with zero balance. Sparrow can show unused addresses after the last used one.\n\n"
    "Hover over each of the two addresses. If the path ends in ../0/48, the index is 48. "
    "Enter the higher number as the end and leave the start at 0. "
    "If only one list has a used address, use that index."
)
SPARROW_IMPORT_HELP = (
    "Use your own private Bitcoin Core node in both Sparrow and TxCheck. Before syncing in Sparrow, "
    "open Settings or Preferences, then Server, and select Bitcoin Core. Verify the URL points to your node. "
    "Use 127.0.0.1 or localhost for this computer, or the private address of your own node. Click Test Connection, "
    "then check Sparrow’s status-bar connection toggle before syncing.\n\n"
    "If Sparrow has synced through a public or third-party server, that operator may already have seen and "
    "linked wallet lookups. The CSV supplies wallet addresses. TxCheck scans them only against the private "
    "Bitcoin Core node you configure.\n\n"
    "In Sparrow, open the wallet’s Addresses tab. Click the export icon beside Receive Addresses and again "
    "beside Change Addresses. Select both CSVs from the same account in TxCheck. Verify they include the "
    "highest used index in each branch, including addresses with zero balance. Re-export as needed."
)


@dataclass
class NodeJob:
    endpoint: Endpoint
    scan: Optional[ScanRequest]
    setup_error: str = ""
    stop: threading.Event = field(default_factory=threading.Event)


@dataclass
class NodeView:
    job: Optional[NodeJob] = None
    progress: str = "Ready"
    failure_scope: str = ""
    failure: str = ""


@dataclass(frozen=True)
class ScanView:
    exposures: list
    coverage: str
    checked: Optional[CheckedReview]
    filename: str
    saved: bool = False
    review_error: str = ""


class NodePanel(ttk.LabelFrame):
    settings_fields = ("host", "port", "tls", "ca_file", "username", "password", "cookie", "start_height")

    def __init__(self, parent, on_check):
        super().__init__(parent, text="Your private Bitcoin Core node", padding=(12, 8))
        self.host = tk.StringVar(value="127.0.0.1")
        self.port = tk.StringVar(value="8332")
        self.tls = tk.BooleanVar()
        self.ca_file = tk.StringVar()
        self.username = tk.StringVar()
        self.password = tk.StringVar()
        self.cookie = tk.StringVar()
        self.start_height = tk.StringVar(value="0")
        self.status = tk.StringVar(value="Connection has yet to be checked.")
        self.columnconfigure(1, weight=1)
        self.field("Host or IP", self.host, 0, 0, 14)
        self.field("Port", self.port, 0, 2, 8)
        ttk.Checkbutton(self, text="Use TLS", variable=self.tls).grid(
            row=1, column=0, columnspan=2, sticky="w"
        )
        self.check_button = ttk.Button(self, text="Check connection", command=on_check)
        self.check_button.grid(row=1, column=2, columnspan=2, sticky="e")
        self.field("TLS CA file", self.ca_file, 2, 0, width=12, span=2)
        ttk.Button(self, text="Browse…", command=lambda: self.browse(
            self.ca_file, "Choose TLS CA certificate"
        )).grid(row=2, column=3, sticky="ew")
        self.field("RPC user", self.username, 3, 0, 12)
        self.field("Password", self.password, 3, 2, 8, show="•")
        self.field("Cookie file", self.cookie, 4, 0, width=12, span=2)
        ttk.Button(self, text="Browse…", command=lambda: self.browse(
            self.cookie, "Choose Bitcoin Core .cookie file"
        )).grid(row=4, column=3, sticky="ew")
        self.field("Start block", self.start_height, 5, 0, 10)
        ttk.Label(self, text="0 scans from genesis", style="Muted.TLabel").grid(
            row=5, column=2, columnspan=2, sticky="w"
        )
        ttk.Label(self, textvariable=self.status, wraplength=365, style="Muted.TLabel").grid(
            row=6, column=0, columnspan=4, sticky="w", pady=(6, 0)
        )
        for field in (self.host, self.port, self.tls, self.ca_file, self.username, self.password, self.cookie):
            field.trace_add("write", self.connection_changed)

    def field(self, label, variable, row, column, width=18, show="", span=1):
        ttk.Label(self, text=label).grid(row=row, column=column, sticky="w", padx=(0, 7), pady=1)
        ttk.Entry(self, textvariable=variable, width=width, show=show).grid(
            row=row, column=column + 1, columnspan=span, sticky="ew", padx=(0, 8), pady=1
        )

    def browse(self, variable, title):
        path = filedialog.askopenfilename(parent=self, title=title)
        if path:
            variable.set(path)

    def connection_changed(self, *_):
        self.status.set("Connection settings changed.")

    def save_settings(self, remember_credentials):
        values = {name: getattr(self, name).get() for name in self.settings_fields}
        if not remember_credentials:
            values["password"] = ""
        return values

    def load_settings(self, values):
        for name in self.settings_fields:
            if name in values:
                getattr(self, name).set(values[name])
        self.status.set("Saved settings loaded. Check connection to verify.")

    def endpoint(self):
        host = self.host.get().strip()
        if host.startswith("[") and host.endswith("]"):
            host = host[1:-1]
        if not host or any(c.isspace() or c in "/?#@\\" for c in host):
            raise ValueError("Enter a host name or IP address in the Host or IP field.")
        if ":" in host:
            try:
                ipaddress.IPv6Address(host)
            except ValueError:
                raise ValueError("Put the port in the separate Port field.") from None
        try:
            port = int(self.port.get())
            if not 1 <= port <= 65535:
                raise ValueError
        except ValueError:
            raise ValueError("Enter a port from 1 to 65535.") from None
        return Endpoint(
            host, port, self.tls.get(), self.username.get().strip(),
            self.password.get(), self.cookie.get().strip(), self.ca_file.get().strip(),
        )


class App:
    def __init__(self, root, store=None):
        self.root = root
        self.store = store if store is not None else default_store()
        self.theme_name = tk.StringVar(value=self.load_theme())
        self.palette = palette_for(self.theme_name.get())
        self.messages = queue.Queue()
        self.scan_views = {}
        self.loaded_views = set()
        self.rendered_selection = None
        self.rows = {}
        self.resolutions = {}
        self.coin_review = None
        self.checked_review = None
        self.guidance_window = None
        self.result_summary = ""

        self.remember_key = tk.BooleanVar(value=False)
        self.remember_credentials = tk.BooleanVar(value=False)
        self.remember_history = tk.BooleanVar(value=True)
        self.refresh_on_startup = tk.BooleanVar(value=False)

        root.title("TxCheck")
        root.geometry("1140x875")
        root.minsize(815, 760)
        apply_theme(root, self.palette)
        menu = tk.Menu(root)
        settings = tk.Menu(menu, tearoff=False)
        settings.add_command(label="Save settings…", command=self.settings_dialog)
        theme = tk.Menu(settings, tearoff=False)
        for name in THEME_CHOICES:
            theme.add_radiobutton(label=name, value=name, variable=self.theme_name, command=self.change_theme)
        settings.add_cascade(label="Theme", menu=theme)
        menu.add_cascade(label="Settings", menu=settings)
        root.configure(menu=menu)
        for item in (menu, settings, theme):
            style_menu(item, self.palette)
        main = ttk.Frame(root, padding=(19, 14), style="Workspace.TFrame")
        main.pack(fill="both", expand=True)
        main.columnconfigure(0, weight=1)
        main.rowconfigure(5, weight=1)

        header = ttk.Frame(main, padding=(18, 5, 18, 7), style="Header.TFrame")
        header.grid(row=0, rowspan=2, column=0, sticky="ew", pady=(0, 11))
        ttk.Label(header, text="TxCheck", style="Title.TLabel").pack(anchor="w")
        ttk.Label(
            header, text="Check wallet exposure using only your own private Bitcoin Core node", style="Subtitle.TLabel"
        ).pack(anchor="w", pady=(1, 0))
        self.setup = ttk.Frame(main, style="Workspace.TFrame")
        self.setup.grid(row=3, column=0, sticky="ew", pady=(0, 10))
        self.setup.columnconfigure(0, weight=3)
        self.setup.columnconfigure(1, weight=2)
        self.core = NodePanel(self.setup, self.check_connection)
        self.core.grid(row=0, column=0, sticky="nsew", padx=(0, 11), pady=(3, 0))
        self.node_view = NodeView()
        self.add_connection_strip(main)

        wallet_data = ttk.LabelFrame(self.setup, text="Wallet data", padding=4)
        wallet_data.grid(row=0, column=1, sticky="nsew", pady=(3, 0))
        self.wallet_input = ttk.Notebook(wallet_data)
        self.wallet_input.pack(fill="both", expand=True)
        wallet = ttk.Frame(self.wallet_input, padding=12)
        self.wallet_input.add(wallet, text="Extended public key")
        self.sparrow_panel = ttk.Frame(self.wallet_input, padding=12)
        self.wallet_input.add(self.sparrow_panel, text="Sparrow CSV")
        wallet.columnconfigure(2, weight=1)
        self.key = tk.StringVar()
        self.profile = tk.StringVar(value=AUTO)
        self.first = tk.StringVar(value="0")
        self.last = tk.StringVar(value="99")
        self.address_count = tk.StringVar()
        ttk.Label(wallet, text="Account xpub or zpub").grid(row=0, column=0, columnspan=3, sticky="w")
        key_entry = ttk.Entry(wallet, textvariable=self.key, show="•", width=1)
        key_entry.grid(row=1, column=0, columnspan=4, sticky="ew", pady=(4, 8))
        visible = tk.BooleanVar()
        ttk.Checkbutton(wallet, text="Show key", variable=visible, command=lambda: key_entry.configure(
            show="" if visible.get() else "•"
        )).grid(row=0, column=3, sticky="e")
        ttk.Label(wallet, text="Address type").grid(row=2, column=0, columnspan=4, sticky="w")
        ttk.Combobox(wallet, state="readonly", textvariable=self.profile, values=PROFILES, width=24).grid(
            row=3, column=0, columnspan=4, sticky="ew", pady=(4, 8)
        )
        ttk.Label(wallet, text="Address index range").grid(row=4, column=0, columnspan=3, sticky="w")
        range_help = ttk.Button(wallet, text="?", width=2)
        range_help.grid(row=4, column=3, sticky="e")
        attach_tooltip(range_help, ADDRESS_RANGE_HELP)
        ttk.Entry(wallet, textvariable=self.first, width=8).grid(row=5, column=0, sticky="w", pady=4)
        ttk.Label(wallet, text="to").grid(row=5, column=1, padx=7)
        ttk.Entry(wallet, textvariable=self.last, width=8).grid(row=5, column=2, sticky="w")
        ttk.Label(wallet, textvariable=self.address_count, wraplength=265, style="Muted.TLabel").grid(
            row=6, column=0, columnspan=4, sticky="w"
        )
        self.first.trace_add("write", self.update_address_count)
        self.last.trace_add("write", self.update_address_count)
        self.update_address_count()
        self.sparrow_files = ()
        self.sparrow_addresses = None
        self.sparrow_status = tk.StringVar(value="Choose both receive and change CSV files from one account.")
        ttk.Button(self.sparrow_panel, text="Import address CSVs…", command=self.import_sparrow).pack(anchor="w")
        ttk.Label(self.sparrow_panel, textvariable=self.sparrow_status, wraplength=285).pack(anchor="w", pady=(7, 8))
        ttk.Label(self.sparrow_panel, text=(
            "Before syncing in Sparrow, verify that it uses your own private Bitcoin Core node."
        ), wraplength=285, style="Muted.TLabel").pack(anchor="w")
        ttk.Button(self.sparrow_panel, text="Check Sparrow’s server and export files", command=lambda: messagebox.showinfo(
            "Sparrow privacy and export", SPARROW_IMPORT_HELP, parent=self.root
        )).pack(anchor="w", pady=(6, 0))

        actions = ttk.Frame(main, style="Workspace.TFrame")
        actions.grid(row=4, sticky="ew", pady=(0, 8))
        self.scan_button = ttk.Button(actions, text="Scan / refresh wallet", command=self.scan, style="Primary.TButton")
        self.scan_button.pack(side="left")
        self.cancel_button = ttk.Button(actions, text="Cancel", command=self.cancel, state="disabled")
        self.cancel_button.pack(side="left", padx=8)
        self.setup_button = ttk.Button(actions, text="Hide setup", command=self.toggle_setup)
        self.setup_button.pack(side="right")
        self.progress_label = tk.StringVar(value="Ready")
        ttk.Label(actions, textvariable=self.progress_label, wraplength=475, style="Toolbar.TLabel").pack(
            side="left", padx=6
        )
        self.spinner = ttk.Progressbar(actions, mode="indeterminate", length=75)

        self.result_tabs = ttk.Notebook(main)
        self.result_tabs.grid(row=5, sticky="nsew")
        current = ttk.Frame(self.result_tabs, padding=(12, 9))
        results = ttk.Frame(self.result_tabs, padding=(12, 6))
        self.result_tabs.add(current, text="Exposed UTXOs")
        self.result_tabs.add(results, text="Exposure history")
        self.coin_summary = tk.StringVar(value="Scan your wallet to check for unspent outputs with exposed keys.")
        self.coin_status = tk.StringVar()
        ttk.Label(current, textvariable=self.coin_summary, wraplength=730, style="Heading.TLabel").pack(anchor="w")
        ttk.Label(current, textvariable=self.coin_status, wraplength=730, style="Muted.TLabel").pack(
            anchor="w", pady=(3, 6)
        )
        self.current_content = ttk.Frame(current)
        self.guidance_button = ttk.Button(
            current, text="Sparrow instructions", command=self.show_guidance, state="disabled"
        )
        self.guidance_button.pack(side="bottom", anchor="w", pady=(5, 0))
        self.current_content.pack(fill="both", expand=True)
        results.columnconfigure(0, weight=1)
        self.summary = tk.StringVar(value="Scan a wallet to see results here.")
        ttk.Label(results, textvariable=self.summary, wraplength=740, style="History.TLabel").grid(
            row=0, column=0, columnspan=2, sticky="w", pady=(0, 6)
        )
        ttk.Label(
            results, textvariable=self.coin_status, wraplength=740, style="Muted.TLabel"
        ).grid(row=1, column=0, columnspan=2, sticky="w", pady=(0, 4))
        ttk.Label(
            results, text="Resolved means no confirmed funds remain under the key in this scan. The key stays public.",
            wraplength=740, style="Muted.TLabel",
        ).grid(row=3, column=0, columnspan=2, sticky="w", pady=(5, 0))
        results.rowconfigure(2, weight=1)
        columns = ("status", "height", "location", "path", "evidence", "txid")
        self.table = ttk.Treeview(results, columns=columns, show="headings", selectmode="browse", height=5)
        self.table.grid(row=2, column=0, sticky="nsew")
        for column, label, width, minwidth in zip(
            columns, ("Status", "Block", "Location", "Path", "Evidence", "Exposure TXID"),
            (125, 69, 70, 63, 225, 390), (105, 55, 59, 50, 135, 185),
        ):
            self.table.heading(column, text=label, anchor="w")
            self.table.column(column, width=width, minwidth=minwidth, stretch=column in ("evidence", "txid"))
        self.style_history_rows()
        scroll = ttk.Scrollbar(results, orient="vertical", command=self.table.yview)
        scroll.grid(row=2, column=1, sticky="ns")
        self.table.configure(yscrollcommand=scroll.set)
        self.detail = text_panel(results, self.palette, monospace=True, height=3, width=1, wrap="char")
        self.detail.grid(row=4, column=0, columnspan=2, sticky="ew", pady=5)
        self.update_text(self.detail, "Select an exposure for its full public key and transaction ID.")
        result_actions = ttk.Frame(results)
        result_actions.grid(row=5, column=0, sticky="w")
        self.txid_button = ttk.Button(result_actions, text="Copy exposure TXID", command=self.copy_exposure_txid, state="disabled")
        self.txid_button.pack(side="left", padx=(0, 6))
        self.copy_button = ttk.Button(result_actions, text="Copy evidence", command=self.copy, state="disabled")
        self.copy_button.pack(side="left")
        self.enable_table_copy(self.table, self.copy)
        self.table.bind("<<TreeviewSelect>>", self.select)
        refresh = self.load_settings()
        self.wallet_input.bind("<<NotebookTabChanged>>", self.render_selected)
        for field in (self.key, self.profile, self.first, self.last):
            field.trace_add("write", self.render_selected)
        for field in (self.core.host, self.core.port, self.core.tls, self.core.start_height):
            field.trace_add("write", self.render_selected)
        self.render_selected()
        self.poll_id = self.root.after(75, self.poll)
        self.startup_id = self.root.after_idle(self.check_startup_node, refresh)
        self.theme_poll_id = None
        self.watch_system_theme()
        self.root.bind("<Destroy>", self.stop_polling)

    def add_connection_strip(self, parent):
        card = ttk.Frame(parent, style="NodeCard.TFrame", padding=(12, 6))
        card.grid(row=2, column=0, sticky="ew", pady=(0, 9))
        card.columnconfigure(0, weight=1)
        self.node_headline = tk.StringVar(value="Waiting to connect")
        self.node_detail = tk.StringVar()
        ttk.Label(card, text="Bitcoin Core", style="History.TLabel").grid(row=0, column=0, sticky="w")
        ttk.Label(card, textvariable=self.node_headline, style="NodeHeight.TLabel").grid(row=0, column=1, sticky="e")
        detail = ttk.Label(card, textvariable=self.node_detail, style="Muted.TLabel")
        detail.grid(row=1, column=0, columnspan=2, sticky="ew", pady=(2, 0))
        card.bind("<Configure>", lambda event: detail.configure(wraplength=max(1, event.width - 24)))
        for setting in (self.core.host, self.core.port, self.core.tls, self.core.username,
                        self.core.password, self.core.cookie, self.core.ca_file):
            setting.trace_add("write", lambda *_: self.show_node_status(
                "Settings changed", "Use Check connection to read the current block height."
            ))

    def show_node_status(self, headline, detail):
        self.node_headline.set(headline)
        self.node_detail.set(detail)

    def stop_polling(self, event):
        if event.widget is self.root:
            if self.node_view.job is not None:
                self.node_view.job.stop.set()
            self.root.after_cancel(self.poll_id)
            if self.startup_id is not None:
                self.root.after_cancel(self.startup_id)
            if self.theme_poll_id is not None:
                self.root.after_cancel(self.theme_poll_id)

    def update_address_count(self, *_):
        try:
            first, last = int(self.first.get()), int(self.last.get())
            count = last - first + 1 if last >= first >= 0 else 0
        except ValueError:
            count = 0
        self.address_count.set(
            f"Checks {count:,} receiving + {count:,} change." if count else "Enter the first and last address indices."
        )

    def check_startup_node(self, refresh):
        self.startup_id = None
        if refresh:
            self.scan()
        else:
            self.check_connection()

    def toggle_setup(self):
        if self.setup.winfo_manager():
            self.setup.grid_remove()
            self.setup_button.configure(text="Show setup")
        else:
            self.setup.grid()
            self.setup_button.configure(text="Hide setup")

    def load_theme(self):
        try:
            settings = self.store.read("appearance.bin")
            name = settings.get("theme") if isinstance(settings, dict) else None
            return name if name in THEME_CHOICES else "System"
        except (OSError, ValueError, KeyError, TypeError):
            return "System"

    def watch_system_theme(self):
        self.theme_poll_id = None
        if self.theme_name.get() == "System":
            self.update_theme()
            self.theme_poll_id = self.root.after(1500, self.watch_system_theme)

    def update_theme(self):
        palette = palette_for(self.theme_name.get())
        if palette is not self.palette:
            self.palette = palette
            apply_theme(self.root, self.palette)
            self.style_history_rows()

    def change_theme(self):
        name = self.theme_name.get()
        if self.theme_poll_id is not None:
            self.root.after_cancel(self.theme_poll_id)
            self.theme_poll_id = None
        if name == "System":
            self.watch_system_theme()
        else:
            self.update_theme()
        try:
            self.store.write("appearance.bin", {"theme": name})
        except (OSError, ValueError) as error:
            messagebox.showwarning("Theme changed for this session", f"Could not save the theme. {error}", parent=self.root)

    def style_history_rows(self):
        for label, (background, foreground) in self.palette.history_colors.items():
            self.table.tag_configure(label, background=background, foreground=foreground)

    def settings_dialog(self):
        window = tk.Toplevel(self.root)
        window.configure(background=self.palette.background)
        window.title("Save TxCheck settings")
        window.transient(self.root)
        window.resizable(False, False)
        frame = ttk.Frame(window, padding=16)
        frame.pack(fill="both", expand=True)
        storage_note = "Saved data is encrypted for your Windows user." if self.store.persistent else (
            "Settings and scan history stay in memory until you close TxCheck on this platform."
        )
        ttk.Label(
            frame, wraplength=380, justify="left",
            text=f"Save the current connection fields and scan range. {storage_note}",
        ).pack(anchor="w", pady=(0, 10))
        key = tk.BooleanVar(value=self.remember_key.get())
        credentials = tk.BooleanVar(value=self.remember_credentials.get())
        history = tk.BooleanVar(value=self.remember_history.get())
        startup = tk.BooleanVar(value=self.refresh_on_startup.get())
        ttk.Checkbutton(frame, text="Remember the extended public key", variable=key).pack(anchor="w")
        ttk.Checkbutton(frame, text="Remember the Bitcoin Core RPC password", variable=credentials).pack(anchor="w")
        ttk.Checkbutton(frame, text="Use and update saved scan history", variable=history).pack(anchor="w")
        if self.store.persistent:
            ttk.Checkbutton(frame, text="Refresh saved Bitcoin Core wallet on startup", variable=startup).pack(anchor="w")
            ttk.Label(frame, text="Turning off history leaves existing encrypted history files on disk.",
                      wraplength=380).pack(anchor="w", pady=(5, 0))
        buttons = ttk.Frame(frame)
        buttons.pack(anchor="e", pady=(12, 0))

        def save():
            try:
                self.save_settings(key.get(), credentials.get(), history.get(), startup.get())
            except (OSError, ValueError) as error:
                messagebox.showerror("Settings could not be saved", str(error), parent=window)
                return
            window.destroy()

        ttk.Button(buttons, text="Cancel", command=window.destroy).pack(side="left", padx=6)
        ttk.Button(buttons, text="Save", command=save).pack(side="left")
        window.bind("<Escape>", lambda _: window.destroy())
        window.grab_set()

    def save_settings(self, key, credentials, history, startup=False):
        self.write_settings(key, credentials, history, startup)
        self.remember_key.set(key)
        self.remember_credentials.set(credentials)
        self.remember_history.set(history)
        self.refresh_on_startup.set(startup)
        status = "Settings saved." if self.store.persistent else "Settings saved for this session."
        self.set_progress(status)

    def using_sparrow(self):
        return self.wallet_input.select() == str(self.sparrow_panel)

    def import_sparrow(self):
        paths = filedialog.askopenfilenames(
            parent=self.root, title="Choose Sparrow receive and change address CSVs",
            filetypes=[("Sparrow address CSV", "*.csv")],
        )
        if paths:
            try:
                self.load_sparrow_files(paths)
            except (OSError, ValueError, csv.Error) as error:
                messagebox.showerror("Sparrow import failed", str(error), parent=self.root)
                return
            self.render_selected()

    def load_sparrow_files(self, paths):
        imported = read_addresses(paths)
        self.sparrow_files = tuple(paths)
        self.sparrow_addresses = imported
        receive, change = imported.counts
        status = f"Imported {receive:,} receive and {change:,} change addresses."
        if not receive or not change:
            status += " Import both branches for wallet coverage."
        self.sparrow_status.set(status)

    def write_settings(self, key, credentials, history, startup):
        encoded = self.key.get().strip() if key else ""
        if encoded and not self.using_sparrow():
            read_account(encoded)
        self.store.write("settings.bin", {
            "core": self.core.save_settings(credentials),
            "key": encoded, "profile": self.profile.get(),
            "first": self.first.get(), "last": self.last.get(),
            "remember_key": key, "remember_credentials": credentials, "remember_history": history,
            "refresh_on_startup": startup,
            "autosave_scan_setup": True,
            "sparrow_mode": self.using_sparrow(), "sparrow_files": self.sparrow_files,
        })

    def load_settings(self):
        try:
            saved = self.store.read("settings.bin")
            if saved is None:
                return
            self.core.load_settings(saved["core"])
            for name in ("key", "profile", "first", "last", "remember_key", "remember_credentials", "remember_history"):
                getattr(self, name).set(saved[name])
            self.refresh_on_startup.set(saved.get("refresh_on_startup", True))
            if saved.get("sparrow_mode"):
                self.wallet_input.select(self.sparrow_panel)
            if saved.get("sparrow_files"):
                try:
                    self.load_sparrow_files(saved["sparrow_files"])
                except (OSError, ValueError, csv.Error):
                    self.sparrow_status.set("Saved Sparrow files could not be read. Import the CSVs again.")
            ready = self.sparrow_addresses is not None if self.using_sparrow() else bool(self.key.get())
            if self.remember_history.get() and ready:
                endpoint, request = self.scan_request()
                if request.start and not saved.get("autosave_scan_setup"):
                    # Older versions saved a genesis checkpoint without updating the start field.
                    _, genesis = self.scan_request(start=0)
                    try:
                        genesis_view = self.load_scan_view(genesis)
                    except (OSError, ValueError, KeyError, TypeError):
                        genesis_view = None
                    if genesis_view is not None:
                        self.core.start_height.set("0")
                        request = genesis
                completed = self.load_scan_view(request)
                partial = self.store.read(request.progress_filename) if completed is None else None
                if completed is not None or partial is not None:
                    if completed is None:
                        self.node_view.progress = f"Saved scan progress through block {partial['height']:,}."
                    else:
                        self.node_view.progress = "Saved history loaded."
                    if self.refresh_on_startup.get():
                        if endpoint.cookie or (endpoint.username and endpoint.password):
                            return True
                        self.node_view.progress = "Enter Core RPC credentials to refresh."
        except (OSError, ValueError, KeyError, TypeError) as error:
            self.node_view.progress = f"Saved data could not be loaded. {error}"
        return False

    def load_scan_view(self, request):
        filename = request.filename
        if self.remember_history.get() and filename not in self.loaded_views and filename not in self.scan_views:
            cached = self.store.read(filename)
            if cached is not None:
                coverage = describe_coverage(request, cached["chain"], cached["height"])
                self.scan_views[filename] = ScanView(
                    saved_exposures(cached), coverage, CheckedReview.from_snapshot(cached), filename, saved=True
                )
            self.loaded_views.add(filename)
        return self.scan_views.get(filename)

    def render_selected(self, *_):
        state = self.node_view
        filename = ""
        view = None
        try:
            _, request = self.scan_request()
        except ValueError:
            pass
        else:
            filename = request.filename
            try:
                view = self.load_scan_view(request)
            except (OSError, ValueError, KeyError, TypeError) as error:
                state.progress = f"Saved data could not be loaded. {error}"

        scanning = bool(state.job and state.job.scan and state.job.scan.filename == filename)
        refresh_error = state.failure if state.failure_scope == filename else ""
        selection = filename, id(view), scanning, refresh_error
        if selection != self.rendered_selection:
            self.rendered_selection = selection
            if view is None:
                self.reset_results()
                self.summary.set("Scan this node to see its exposure history.")
                self.coin_summary.set("Scan this node to check for unspent outputs with exposed keys.")
                if scanning:
                    self.summary.set("Scan in progress. Results appear after the scan completes.")
                    self.coin_summary.set("Scanning for exposed UTXOs…")
                elif refresh_error:
                    self.summary.set(refresh_error)
                    self.coin_summary.set("Current UTXOs could not be verified.")
            else:
                self.show_results(view)
                if scanning:
                    self.summary.set(f"{self.result_summary}\nChecking for new blocks…")
            note = "Refreshing exposed UTXOs through this node…" if scanning else refresh_error
            if note:
                if self.checked_review:
                    note += f" Showing last check from {self.checked_review.seen_at()}."
                self.coin_status.set(note)
        self.update_toolbar()

    def set_progress(self, message):
        self.node_view.progress = message
        self.progress_label.set(message)

    def update_toolbar(self):
        state = self.node_view
        job = state.job
        self.progress_label.set(state.progress)
        self.scan_button.state(["disabled"] if job else ["!disabled"])
        can_cancel = job is not None and job.scan is not None and not job.stop.is_set()
        self.cancel_button.state(["!disabled"] if can_cancel else ["disabled"])
        if job and not self.spinner.winfo_manager():
            self.spinner.pack(side="right")
            self.spinner.start(12)
        elif not job and self.spinner.winfo_manager():
            self.spinner.stop()
            self.spinner.pack_forget()

    def check_connection(self):
        if self.node_view.job is not None:
            return
        try:
            endpoint = self.core.endpoint()
        except ValueError as error:
            self.core.status.set(str(error))
            self.show_node_status("Setup needed", str(error))
            return
        self.core.status.set("Checking connection…")
        self.start_job(endpoint, None)

    def scan_request(self, *, start=None):
        endpoint = self.core.endpoint()
        if start is None:
            start = self.scan_start()
        if self.using_sparrow():
            imported = self.sparrow_addresses
            if imported is None:
                raise ValueError("Import Sparrow receive and change address CSVs first.")
            filename = history_filename("sparrow:" + imported.fingerprint, endpoint, (), 0, 0, start)
            return endpoint, ScanRequest(None, "main" in imported.chains, (), 0, 0, start, filename, imported)
        encoded = self.key.get().strip()
        account, version = read_account(encoded)
        profiles = select_profiles(version, self.profile.get())
        try:
            first, last = int(self.first.get()), int(self.last.get())
        except ValueError:
            raise ValueError("Enter whole numbers for the child indices.") from None
        if not 0 <= first <= last < 2**31 or last - first >= 10_000:
            raise ValueError("Choose up to 10,000 child indices from 0 to 2,147,483,647.")
        filename = history_filename(encoded, endpoint, profiles, first, last, start)
        return endpoint, ScanRequest(account, version[0], profiles, first, last, start, filename)

    def scan_start(self):
        try:
            start = int(self.core.start_height.get())
        except ValueError:
            raise ValueError("Enter a whole number for the start block.") from None
        if start < 0:
            raise ValueError("Start block must be zero or higher.")
        return start

    def scan(self):
        if self.node_view.job is not None:
            return
        try:
            endpoint, request = self.scan_request()
        except ValueError as error:
            self.set_progress(str(error))
            return
        setup_error = ""
        if self.remember_history.get():
            try:
                self.write_settings(self.remember_key.get(), self.remember_credentials.get(),
                                    True, self.refresh_on_startup.get())
            except (OSError, ValueError) as error:
                setup_error = f"Scan setup could not be saved. {error}"
        self.start_job(endpoint, request, setup_error)

    def start_job(self, endpoint, scan, setup_error=""):
        state = self.node_view
        job = NodeJob(endpoint, scan, setup_error)
        state.job = job
        if scan:
            state.failure_scope = state.failure = ""
        self.core.check_button.state(["disabled"])
        self.show_node_status("Connecting…", "Reading the node’s current block height.")
        self.set_progress("Connecting to your node…")
        self.render_selected()
        threading.Thread(
            target=self.worker, args=(job, self.remember_history.get()), daemon=True
        ).start()

    def cancel(self):
        job = self.node_view.job
        if job is not None and job.scan is not None:
            job.stop.set()
            self.set_progress("Cancel requested. Waiting for the current step.")
            self.update_toolbar()

    def worker(self, job, remember_history):
        scan = job.scan

        def check():
            if job.stop.is_set():
                raise Cancelled

        def report(kind, data):
            self.messages.put((job, kind, data))

        def progress(message):
            report("progress", message)

        tip = None

        def failure(message):
            if tip is None:
                report("node_unavailable", message)
            report("error", message)

        try:
            lock = self.store.scan_lock(scan.filename) if scan and remember_history else nullcontext()
            with lock, BitcoinCore(job.endpoint) as node:
                tip = node.tip()
                transport = "Verified TLS" if job.endpoint.tls else "Plaintext RPC"
                storage = f"Pruned below {node.prune_height:,}" if node.pruned else "Archival node"
                detail = f"{storage} · {tip.note or 'Block filters ready'} · {transport}"
                report("node_tip", (f"Block {tip.height:,}", f"{tip.chain} · {detail}"))
                if not scan:
                    report("connected", None)
                    return
                if scan.imported and tip.chain not in scan.imported.chains:
                    raise NodeError(f"The Sparrow addresses are for a different network. Your node reports {tip.chain}.")
                if not scan.imported and (tip.chain == "main") != scan.mainnet:
                    raise NodeError(f"The extended key is for a different network. Your node reports {tip.chain}.")
                if tip.note:
                    raise NodeError(tip.note)
                progress("Preparing wallet scripts and history…")
                saved = partial = save_progress = None
                if remember_history:
                    try:
                        saved = self.store.read(scan.filename)
                    except (OSError, ValueError, KeyError):
                        progress("Saved scan was unreadable. Rebuilding wallet history…")
                    try:
                        partial = self.store.read(scan.progress_filename)
                    except (OSError, ValueError, KeyError):
                        progress("Saved scan progress was unreadable. Checking completed history…")

                    def save_progress(data):
                        try:
                            self.store.write(scan.progress_filename, data)
                        except (OSError, ValueError) as error:
                            raise NodeError(f"Could not save progress at block {data['height']:,}. {error}") from error

                result, exposures, snapshot, advanced = scan_history(
                    node, tip, scan, saved, check, progress, partial=partial, save_progress=save_progress
                )
                progress("Checking confirmed unspent outputs…")
                review = self.remediation(node, result, exposures, tip, check)
                check()
                if node.block_hash(tip.height) != tip.block_hash:
                    raise NodeError("The node changed chains during the scan. Retry the scan.")
                save_error = ""
                if not review.error:
                    snapshot["utxo_review"] = CheckedReview.now(review, tip.height).record()
                checked = CheckedReview.from_snapshot(snapshot)
                if remember_history and (advanced or not review.error):
                    try:
                        self.store.write(scan.filename, snapshot)
                    except (OSError, ValueError) as error:
                        save_error = f"Scan complete. History could not be saved. {error}"
                coverage = describe_coverage(scan, tip.chain, tip.height)
                view = ScanView(exposures, coverage, checked, scan.filename, review_error=review.error)
                report("result", (view, save_error))
        except Cancelled:
            report("cancelled", "Scan cancelled.")
        except ssl.SSLCertVerificationError as error:
            failure(f"TLS certificate verification failed. {error.verify_message}")
        except NODE_ERRORS as error:
            if job.stop.is_set():
                report("cancelled", "Scan cancelled.")
            else:
                failure(str(error))
        except RESPONSE_ERRORS as error:
            failure(f"The node returned an unexpected data format ({type(error).__name__}).")

    def remediation(self, node, result, exposures, tip, check):
        check()
        try:
            outputs = list(node.unspent(result.unspent_candidates(exposures), tip, check))
        except NODE_ERRORS as error:
            check()
            return guidance(exposures, (), tip, error=str(error))
        except RESPONSE_ERRORS:
            check()
            return guidance(exposures, (), tip, error="The node returned an unexpected data format.")
        check()
        return guidance(exposures, outputs, tip)

    def poll(self):
        try:
            while True:
                job, kind, data = self.messages.get_nowait()
                state = self.node_view
                if state.job is not job:
                    continue
                if kind == "progress":
                    if not job.stop.is_set():
                        self.set_progress(data)
                    continue
                if kind in ("node_tip", "node_unavailable"):
                    headline, detail = data if kind == "node_tip" else ("Connection unavailable", data)
                    self.connection_status(job.endpoint, headline, detail)
                    continue
                state.job = None
                self.core.check_button.state(["!disabled"])
                if kind == "connected":
                    state.progress = "Connection check complete."
                elif kind == "result":
                    view, save_error = data
                    self.scan_views[view.filename] = view
                    save_error = " ".join(filter(None, (job.setup_error, save_error)))
                    state.progress = save_error or ("UTXO check incomplete." if view.review_error else "Scan complete.")
                elif job.scan is not None:
                    state.failure_scope = job.scan.filename
                    state.failure = data if kind == "cancelled" else f"Refresh stopped. {data}"
                    state.progress = "Scan stopped."
                else:
                    state.progress = "Connection check failed."
                self.render_selected()
        except queue.Empty:
            pass
        self.poll_id = self.root.after(75, self.poll)

    def reset_results(self):
        self.table.delete(*self.table.get_children())
        self.rows.clear()
        self.resolutions.clear()
        self.result_summary = ""
        self.clear_guidance()
        self.select()

    def clear_guidance(self):
        self.coin_review = None
        self.checked_review = None
        self.coin_summary.set("")
        self.coin_status.set("")
        for widget in self.current_content.winfo_children():
            widget.destroy()
        self.guidance_button.state(["disabled"])
        if self.guidance_window is not None and self.guidance_window.winfo_exists():
            self.guidance_window.destroy()

    def show_results(self, view):
        self.reset_results()
        exposures, checked = view.exposures, view.checked
        saved, review_error = view.saved, view.review_error
        self.checked_review = checked
        if checked:
            self.resolutions = {
                (state.path, state.taproot): state for state in checked.review.resolutions
            }
        for row in exposures:
            status = self.exposure_status(row)
            item = self.table.insert("", "end", values=(
                status, f"{row.height:,}", row.location, row.path, row.evidence, row.txid
            ), tags=(status,))
            self.rows[item] = row
        title = "No public-key exposures found"
        if exposures:
            count = len({row.txid for row in exposures})
            title = f"Exposures found in {count:,} transaction{'s' if count != 1 else ''}"
        if checked:
            review = checked.review
            self.coin_review = review
            self.guidance_button.state(["!disabled"])
            self.coin_summary.set(review.summary)
            if review.outputs:
                self.output_table(self.current_content, review.outputs)
            label = "Saved check" if saved or review_error else "Last checked"
            self.coin_status.set(f"{label} {checked.seen_at()}.")
        elif saved:
            self.coin_summary.set("Exposed UTXOs have yet to be checked for this wallet.")
            self.coin_status.set("Refresh your wallet to check current UTXOs.")
        if review_error:
            if not checked:
                self.coin_summary.set("Current UTXOs could not be verified.")
            self.coin_status.set(f"{self.coin_status.get()} UTXO check failed. {review_error}".strip())
        prefix = "Saved results · " if saved else ""
        self.result_summary = f"{prefix}{title} · {view.coverage}."
        self.summary.set(self.result_summary)

    def exposure_status(self, row):
        state = self.resolutions.get(exposure_key(row.path, row.profile))
        return state.label if state is not None else "Not checked"

    def connection_status(self, tested_endpoint, headline, detail):
        try:
            if self.core.endpoint() == tested_endpoint:
                self.core.status.set(f"{headline} · {detail}")
                self.show_node_status(headline, detail)
        except ValueError:
            pass  # Settings were edited while the check was running.

    def select(self, *_):
        selection = self.table.selection()
        row = self.rows.get(selection[0]) if selection else None
        if row is None:
            self.copy_button.state(["disabled"])
            self.txid_button.state(["disabled"])
            self.update_text(self.detail, "Select an exposure for its full public key and transaction ID.")
            return
        status = self.exposure_status(row)
        self.update_text(self.detail, f"{status}  ·  {row.profile}  ·  {row.evidence}\n"
                         f"TXID  {row.txid}\nKey  {row.public_key}")
        self.copy_button.state(["!disabled"])
        self.txid_button.state(["!disabled"])

    @staticmethod
    def update_text(widget, value):
        widget.configure(state="normal")
        widget.delete("1.0", "end")
        widget.insert("1.0", value)
        widget.configure(state="disabled")

    def copy_text(self, value):
        self.root.clipboard_clear()
        self.root.clipboard_append(value)

    def copy_exposure_txid(self):
        selection = self.table.selection()
        if selection:
            self.copy_text(self.rows[selection[0]].txid)

    def copy(self):
        selection = self.table.selection()
        if selection:
            row = self.rows[selection[0]]
            self.copy_text(
                f"Block {row.height} | {row.location} | Path {row.path}\n"
                f"{self.exposure_status(row)} | {row.profile} | {row.evidence}\n"
                f"Transaction ID: {row.txid}\nPublic key: {row.public_key}"
            )

    def enable_table_copy(self, table, copy_row):
        menu = tk.Menu(table, tearoff=False)
        style_menu(menu, self.palette)
        menu.add_command(label="Copy this cell")
        menu.add_command(label="Copy selected row", command=copy_row)

        def context(event):
            item = table.identify_row(event.y)
            column = table.identify_column(event.x)
            if not item or not column:
                return
            table.focus_set()
            table.selection_set(item)
            value = table.set(item, column)
            menu.entryconfigure(0, command=lambda: self.copy_text(value))
            try:
                menu.tk_popup(event.x_root, event.y_root)
            finally:
                menu.grab_release()

        table.bind("<Button-3>", context)
        table.bind("<<Copy>>", lambda _: copy_row())

    def show_guidance(self):
        review = self.coin_review
        if review is None:
            return
        if self.guidance_window is not None and self.guidance_window.winfo_exists():
            self.guidance_window.lift()
            self.guidance_window.focus_set()
            return
        window = tk.Toplevel(self.root)
        window.configure(background=self.palette.background)
        self.guidance_window = window
        window.title("Sparrow instructions")
        window.geometry("730x400")
        window.minsize(575, 330)
        window.transient(self.root)
        frame = ttk.Frame(window, padding=12)
        frame.pack(fill="both", expand=True)
        ttk.Label(frame, text=review.summary, wraplength=775).pack(anchor="w", pady=(0, 8))
        instructions = ttk.Frame(frame)
        instructions.pack(fill="both", expand=True, pady=(8, 0))
        body = text_panel(instructions, self.palette, wrap="word", height=7, width=1)
        body.pack(side="left", fill="both", expand=True)
        self.update_text(body, review.instructions)
        scroll = ttk.Scrollbar(instructions, orient="vertical", command=body.yview)
        scroll.pack(side="right", fill="y")
        body.configure(yscrollcommand=scroll.set)
        ttk.Button(frame, text="Close", command=window.destroy).pack(anchor="e", pady=(8, 0))
        window.bind("<Escape>", lambda _: window.destroy())

    def output_table(self, frame, outputs):
        frame.grid_columnconfigure(0, weight=1)
        frame.grid_rowconfigure(0, weight=1)
        coins = ttk.Frame(frame)
        coins.grid(row=0, column=0, sticky="nsew")
        columns = ("exposure", "sats", "txid", "vout", "path")
        table = ttk.Treeview(coins, columns=columns, show="headings", selectmode="browse", height=4)
        table.pack(side="left", fill="both", expand=True)
        for column, label, width in zip(
            columns, ("Public key", "Sats", "Funding TXID", "Vout", "Path"), (150, 95, 385, 55, 60)
        ):
            table.heading(column, text=label, anchor="w")
            table.column(column, width=width, minwidth=55, stretch=column == "txid")
        scroll = ttk.Scrollbar(coins, orient="vertical", command=table.yview)
        scroll.pack(side="right", fill="y")
        table.configure(yscrollcommand=scroll.set)
        for index, output in enumerate(outputs):
            table.insert("", "end", iid=str(index), values=(
                output.exposure, f"{output.sats:,}", output.txid, output.index, output.path
            ))
        detail = text_panel(frame, self.palette, monospace=True, height=3, width=1, wrap="char")
        detail.grid(row=1, column=0, sticky="ew", pady=(5, 0))
        actions = ttk.Frame(frame)
        actions.grid(row=2, column=0, sticky="w", pady=(5, 0))

        def selected():
            selection = table.selection()
            return outputs[int(selection[0])] if selection else None

        def on_select(*_):
            row = selected()
            if row is not None:
                maturity = f"  ·  Immature until block {row.maturity_height:,}" if row.maturity_height else ""
                self.update_text(detail, f"Exposed address  {row.address or 'Bare P2PK script'}\n"
                                 f"Outpoint  {row.outpoint}\n{row.profile}{maturity}")
                copy_address.state(["!disabled"] if row.address else ["disabled"])

        def copy_value(kind):
            row = selected()
            if row is not None:
                values = {"txid": row.txid, "outpoint": row.outpoint, "address": row.address}
                self.copy_text(values[kind])

        def copy_row():
            row = selected()
            if row is not None:
                self.copy_text(f"{row.exposure}\t{row.sats}\t{row.txid}\t{row.index}\t{row.path}\t{row.address}")

        ttk.Button(actions, text="Copy funding TXID", command=lambda: copy_value("txid")).pack(side="left")
        ttk.Button(actions, text="Copy outpoint", command=lambda: copy_value("outpoint")).pack(side="left", padx=6)
        copy_address = ttk.Button(actions, text="Copy address", command=lambda: copy_value("address"))
        copy_address.pack(side="left")
        self.enable_table_copy(table, copy_row)
        table.bind("<<TreeviewSelect>>", on_select)
        table.selection_set("0")
        on_select()


if __name__ == "__main__":
    window = tk.Tk()
    App(window)
    window.mainloop()
