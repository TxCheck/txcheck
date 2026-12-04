# TxCheck

TxCheck is a watch-only desktop app that shows which Bitcoin UTXOs still use a public key visible on-chain. It checks an account xpub or zpub against the Bitcoin Core or Electrum endpoint you configure.

## Install and run

### Windows

Open **TxCheck.exe** from a Windows x64 release. The executable includes Python and Tk.

From a source checkout, use Python 3.9 or newer with Tkinter. Double-click **Open TxCheck.cmd**, or use a virtual environment from PowerShell:

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m tkinter
.\.venv\Scripts\python.exe app.py
```

### Linux

Install Python 3.9 or newer, Tkinter, and venv on a machine with a graphical desktop. On Debian or Ubuntu:

```sh
sudo apt install python3 python3-venv python3-tk
```

From the source directory:

```sh
python3 -m venv .venv
source .venv/bin/activate
python -m tkinter
python app.py
```

### macOS

Install a current [Python release for macOS](https://www.python.org/downloads/macos/) from python.org. Its installer includes Tkinter. Then run these commands from the source directory in Terminal:

```sh
python3 -m venv .venv
source .venv/bin/activate
python -m tkinter
python app.py
```

Close the small Tk test window before running `app.py`. The source app uses the Python standard library and a Python build with OpenSSL RIPEMD-160 support. To check for it, run `python -c "import hashlib; hashlib.new('ripemd160')"`. Keep the project source and any node credentials separate.

On Windows, TxCheck follows the Windows app theme by default. On Linux and macOS, **System** uses the light theme. Choose **Settings → Theme → Light** or **Dark** to override it.

## Connect to your node

Select the **electrs** or **Bitcoin Core** tab to use your own node. Enter its host name or IP and port, then click **Check connection**. The check works with an empty wallet field and shows the chain and height. The selected tab determines which server is used when you click **Scan / refresh wallet**.

- **electrs** uses its Electrum TCP endpoint. The default is `127.0.0.1:50001`. Enable **Use TLS** if the endpoint serves TLS, commonly on port `50002`. The reported height is the height served by electrs.
- **Bitcoin Core** uses JSON-RPC. The default mainnet endpoint is `127.0.0.1:8332`. Enable RPC on your node and enter its RPC username/password or select a local `.cookie` file. A cookie file takes precedence. Scanning requires Bitcoin Core 25.0 or later and a synced `blockfilterindex=1`. Use an archival node for a full-history Core scan. **Start block** must be at or before the wallet’s first receipt in the checked range so the app can match spending inputs to their funding outputs. HTTPS requires a TLS proxy in front of Core.
- **Public Electrum** offers Blockstream’s Bitcoin mainnet endpoint, `bitcoin-mainnet.blockstream.info:50002`, over TLS. Select this tab and confirm the privacy prompt to start a scan. The scan keeps your xpub, zpub, and raw public keys on your computer and publishes no transactions. Blockstream can associate the script hashes and transaction IDs you request with your connection and see keys already visible in those transactions. For wallet query privacy, use a node you control. The public preset only runs when you start it manually. [Blockstream endpoint documentation](https://help.blockstream.com/blockstream-explorer-api/more/deprecation-of-legacy-electrum-rpc-endpoints)
- TLS verifies the server’s certificate and hostname. For a private CA, select its PEM certificate in **TLS CA file**. Use plaintext on loopback or inside a trusted private connection or tunnel.

The app makes direct connections to the selected endpoint and has no public fallback or telemetry. It derives scripts locally and sends script hashes to electrs or output scripts to Bitcoin Core. The configured endpoint can associate queries from the same scan with each other. Use a node you control or an endpoint you trust with that wallet history. TxCheck uses read-only calls and leaves signing and broadcasting to your wallet.

## Scan a wallet

1. Paste the account-level extended public key from your wallet, such as the export at `m/84'/0'/0'`. Scan each account separately.
2. Set the address type and inclusive address index range. The default **0–99** checks 100 receiving addresses and 100 change addresses. In Sparrow, open **Addresses** and scroll to the last used address in **Receive Addresses** and **Change Addresses**. Include addresses with transaction history and a zero balance. Turn off **View → Bitcoin Addresses → Hide Empty Used Addresses** to reveal them if needed. Sparrow can show unused addresses after the last used one. Hover over the last used address in each list to see its path. If it ends in `../0/48`, the index is **48**. Keep the start at **0** and enter the higher of the two indices as the end. A smaller range can miss findings and unspent outputs. A larger range takes more work to scan. The **?** beside the range shows these steps in the app. For `xpub`, the prefix-based option checks legacy, nested SegWit, and native SegWit. Choose **Taproot (BIP86)** explicitly for a Taproot account. The app also accepts `ypub` and the test-network equivalents `tpub`, `upub`, and `vpub`.
3. Click **Scan / refresh wallet**. Select a historical finding to see its full TXID and public key. Use **Copy exposure TXID**, **Copy evidence**, or right-click a result cell to copy its value. You can also select text in the details area and copy it.

Legacy P2PKH spends reveal the public key in the input script. Native and nested P2WPKH spends reveal it in the witness. P2PK outputs contain the public key directly. BIP86 Taproot outputs expose the tweaked x-only output key as soon as the receiving transaction confirms. Each result includes a block height, a zero-based input or output index, and a derivation path relative to the account.

The scan covers the supported script types and the selected range through the node’s reported height. **No public-key exposures found** describes that coverage. Exposure history covers confirmed transactions. Mempool checks contribute to current output status. Multisig, custom descriptors and arbitrary public-key reuse in unrelated scripts are outside the scan.

## Save settings and refresh

Use **Settings → Save settings…** after entering your connection details and wallet key. The menu saves both node configurations and lets you choose whether to save the extended public key, RPC password, and scan history. On Windows, TxCheck stores encrypted settings and scan files in `%LOCALAPPDATA%\TxCheck`, protected by Windows DPAPI for your Windows user. On Linux and macOS, settings and scan checkpoints stay in memory and are cleared on exit. For cookie authentication, TxCheck remembers the file path and reads the current cookie when connecting.

With saved history enabled, TxCheck retains wallet transactions, the last completed block, and the last successful exposed-UTXO check. On Windows, the **Exposed UTXOs** tab shows the saved check on reopening, with its timestamp and block height. TxCheck then refreshes it through the selected private node when **Refresh saved wallet on startup** is enabled and the connection details are saved. **Scan / refresh wallet** starts a refresh manually. Core begins at the block after the saved checkpoint. Electrs looks up script history through its Electrum endpoint and downloads only confirmed transactions above the checkpoint. If the chain reorganizes past the checkpoint, TxCheck rebuilds the scan from the original start. Different wallet keys, node endpoints, address types, and scan ranges have their own checkpoints.

If a request times out, the scan error names the node method and, for Core block-filter scans, the affected block range. A stopped refresh leaves the last completed checkpoint available for retry.

Each node tab has its own scan progress and results. Switch tabs to review a completed scan or start another while one is still running. **Cancel** acts on the selected tab. If an Electrum history or transaction lookup times out, TxCheck reconnects to the same server and tries that lookup once more.

Scans completed in versions before saved history was added need one new baseline scan before they can refresh incrementally.

## Scan speed and progress

For an initial scan, electrs can look up indexed script history without walking the chain’s block filters. Bitcoin Core scans compact filters over the selected block range. If you know the earliest receipt for the account, set **Start block** to that block or an earlier one to shorten the initial pass.

The Core progress line shows the current range and the last height reported by Core while it works through filters. Core publishes height updates in steps. When TxCheck reads matching transaction data it shows the exact block. Where the node supports `getdescriptoractivity`, TxCheck downloads matching transactions individually for sparsely matched blocks. With older archival Core versions, the node rejects filter false positives before TxCheck downloads candidate blocks.

## Exposed UTXOs

The default **Exposed UTXOs** tab lists confirmed wallet outputs with public keys found visible on-chain that your node still reports as unspent. It checks for spends in the node’s mempool when determining availability and flags immature coinbase outputs. An empty result applies to the configured scan coverage and the time of the last check. Historical findings are in **Exposure history**.

- **Unspent funds** means the node still reports at least one available output under that exposed key.
- **Spend pending** means the node sees unconfirmed spends for the remaining outputs under the key.
- **Resolved** means the last successful check found no confirmed funds remaining under the key within the scan coverage. The public key and the historical entry remain visible. Later payments to the exposed address can bring the finding back to **Unspent funds**.
- **Not checked** means no UTXO status has been verified for that finding yet.

For Sparrow coin control, copy the **funding TXID** and match its output number (**Vout**) in Sparrow’s **UTXOs** tab. Use **Copy outpoint** for the combined `txid:vout`, **Copy address** to match the current address, or right-click a table cell to copy it. The TXID in the historical evidence table can belong to a transaction that already spent a coin. Use the separate UTXO list to identify funds that can still be moved.

You can choose several available outputs for one transaction if your wallet can sign them together and you are comfortable linking them publicly. Use separate transactions when you need separate signing, smaller batches, or privacy between groups of coins. Recheck the listed outputs in your wallet before spending.

Historical exposures are permanent. Public-key publication is normal in the supported spend types and by design for Taproot outputs. A finding alone does not require moving funds. TxCheck provides instructions and leaves signing and broadcasting to your wallet.

## Development

Run `python -m unittest -v` to exercise published derivation vectors, transaction detection, exposure status changes, and both transports using local fixtures. The Windows encryption test runs on Windows. Tests use public test vectors and loopback node fixtures. Include the app version, backend, network, and a scrubbed reproduction when reporting issues. Keep real wallet keys, transaction identifiers, node credentials, and `%LOCALAPPDATA%\TxCheck` files out of Git and shared reports.

### Build the Windows executable

Use 64-bit Windows Python with Tkinter. From PowerShell in the source directory:

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements-build.txt
.\Build-TxCheck.cmd .\.venv\Scripts\python.exe
Get-FileHash .\dist\TxCheck.exe -Algorithm SHA256
```

The build creates a standalone, unsigned `dist\TxCheck.exe`. PyInstaller's build output and the executable are ignored by Git. Attach the executable and checksum to a GitHub release when publishing a build.

- [electrs connection and usage](https://github.com/romanz/electrs/blob/master/doc/usage.md)
- [Bitcoin Core scanblocks RPC](https://bitcoincore.org/en/doc/25.0.0/rpc/blockchain/scanblocks/)
- [Bitcoin Core getdescriptoractivity RPC](https://bitcoincore.org/en/doc/29.0.0/rpc/blockchain/getdescriptoractivity/)
- [BIP84 derivation](https://github.com/bitcoin/bips/blob/master/bip-0084.mediawiki) and [BIP86 derivation](https://github.com/bitcoin/bips/blob/master/bip-0086.mediawiki)
