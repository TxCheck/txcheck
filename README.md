# TxCheck

**TxCheck scans only against your own private Bitcoin Core node.** You can supply the wallet account as an extended public key or as Sparrow receive and change address CSVs. Both inputs use the same Bitcoin Core connection.

TxCheck is a watch-only desktop app for single-signature Bitcoin wallets. It identifies public keys already visible on-chain and shows the related confirmed unspent outputs (UTXOs) and transaction evidence. TxCheck uses read-only RPC. Your wallet handles signing and broadcasting.

Wallet scripts are prepared locally. The account extended public key stays on your computer, and only the configured private Bitcoin Core node receives wallet lookups.

## Run TxCheck

- **Windows x64** · Download `TxCheck.exe` and its SHA-256 checksum from the [latest GitHub release](https://github.com/TxCheck/txcheck/releases/latest). The executable is unsigned and includes Python and Tk. From a source checkout, you can also double-click **Open TxCheck.cmd** or run `python app.py`.
- **macOS and Linux** · Run `python3 app.py` from the source directory or [build for your platform](#verify-and-build-locally). Running from source requires a graphical desktop, Python 3.9 or newer with Tkinter, and OpenSSL RIPEMD-160 support.

## Connect to your own private Bitcoin Core node

1. Enable JSON-RPC and `blockfilterindex=1` on your node. Use Bitcoin Core 25.0 or later and wait for the filter index to sync. An archival node provides the block data needed to scan from genesis.
2. Enter the node's host and port. Mainnet RPC defaults to `127.0.0.1:8332`. Enter the RPC username and password or select a local `.cookie` file. The cookie takes precedence and TxCheck reads its current value when connecting.
3. Click **Check connection**. The app also checks the saved connection at startup and shows the chain, height, pruning, filter readiness, and transport.

TxCheck restricts connections to loopback and private-network addresses. Enter an address for a node you control. Use loopback when Core runs on the same computer. Otherwise, use a trusted private network with an encrypted tunnel or **Use TLS** through a TLS proxy in front of Core. TxCheck verifies the TLS certificate and hostname. If the proxy uses a private CA, select its CA certificate. Without TLS or a tunnel, RPC credentials and wallet lookups travel in plaintext.

## Scan with Sparrow address CSVs

**Use your own private Bitcoin Core node in Sparrow too.** Before syncing, open Sparrow’s **Settings** or **Preferences → Server** and select **Bitcoin Core**. Verify that the URL points to your node. Use `127.0.0.1` or `localhost` for Core on this computer, or your node’s private IP address or hostname. Click **Test Connection**, then check the status-bar connection toggle before syncing. If Sparrow previously synced through a public or third-party server, that operator may already have seen and linked wallet lookups. [Sparrow’s connection guide](https://sparrowwallet.com/docs/connect-node.html)

1. In Sparrow, select the wallet account and open **Addresses**. Click the export icon next to **Receive Addresses** and again next to **Change Addresses** to save two CSV files. Check that the exports include the highest used index in each branch, including addresses whose balance is now zero. [Sparrow’s address export controls](https://github.com/sparrowwallet/sparrow/blob/master/src/main/resources/com/sparrowwallet/sparrow/wallet/addresses.fxml)
2. In TxCheck, open **Sparrow CSV** and click **Import address CSVs…**. Choose both exports from the same account. Confirm the receive and change counts, set **Start block** to **0** for genesis coverage, then click **Scan / refresh wallet**.

The CSVs are read locally. TxCheck converts the addresses to output scripts for queries to your configured Bitcoin Core node. Derivation paths stay local, CSV labels are ignored, and this mode needs no extended key. TxCheck saves the selected file locations with its settings and uses its usual encrypted scan history on Windows. Keep the CSVs private since the files group addresses from one wallet.

Results cover the imported addresses and chosen block range. The import supports single-signature legacy, nested and native SegWit, and Taproot addresses. An address export cannot derive additional addresses or discover an unlisted script form that reused the same key. Re-export both lists as you use new addresses. Changing the imported set selects a new checkpoint. Unchanged exports reuse their existing checkpoint regardless of file order or labels.

## Scan with an extended public key

1. Paste the account-level extended public key from your wallet, such as the export at `m/84'/0'/0'`. Scan each account separately.
2. Set the address type and inclusive address index range. The default **0–99** checks 100 receiving addresses and 100 change addresses. In Sparrow, open **Addresses** and scroll to the last used address in **Receive Addresses** and **Change Addresses**. Include addresses with transaction history and a zero balance. Turn off **View → Bitcoin Addresses → Hide Empty Used Addresses** to reveal them if needed. Sparrow can show unused addresses after the last used one. Hover over the last used address in each list to see its path. If it ends in `../0/48`, the index is **48**. Keep the start at **0** and enter the higher of the two indices as the end. A smaller range can miss findings and unspent outputs. A larger range takes more work to scan. The **?** beside the range shows these steps in the app. For `xpub`, the prefix-based option checks legacy, nested SegWit, and native SegWit. Choose **Taproot (BIP86)** explicitly for a Taproot account. The app also accepts `ypub` and the test-network equivalents `tpub`, `upub`, and `vpub`.
3. Set **Start block** to **0** for a genesis scan. If you already saved a later start block, the app keeps it and calls out the omitted blocks in the results. Changing the start block creates a new scan scope. A first scan from genesis can take a while.
4. Click **Scan / refresh wallet**. Select a historical finding to see its full TXID and public key. Use **Copy exposure TXID**, **Copy evidence**, or right-click a result cell to copy its value. You can also select text in the details area and copy it.

Legacy P2PKH spends reveal the public key in the input script. Native and nested P2WPKH spends reveal it in the witness. P2PK outputs contain the public key directly. BIP86 Taproot outputs expose the tweaked x-only output key as soon as the receiving transaction confirms. Each result includes a block height, a zero-based input or output index, and a derivation path relative to the account.

The scan covers the configured address types, receiving and change indices, and block range. It also checks bare P2PK forms for the derived keys. **No public-key exposures found** describes that coverage through the reported block height. A key reused across supported script types can affect outputs at different addresses. Reuse can go undetected when one of those script types is outside the scan. Multisig, custom descriptors, and other wallet accounts are outside its scope. Exposure history covers confirmed transactions. The node's mempool is used to flag pending spends in the current UTXO review.

## Scan speed and coverage

Bitcoin Core scans its compact block-filter index in batches. TxCheck reads transaction data from candidate blocks to verify matches, and can request individual matching transactions when the node supports `getdescriptoractivity`. The full blockchain stays on your node, and the desktop app keeps a wallet-specific checkpoint. Initial runtime depends on the block range, address range, node performance, and number of matches.

| Choice | What to expect |
| --- | --- |
| Start at block **0** | Broadest block coverage for the selected account, script types, and indices. An archival node is required and the first scan can take a while. |
| Start at a later block | A faster first pass. Earlier blocks are excluded. Choose this only when the omitted history is acceptable, since older receipts or spends can be needed to spot reuse or match funding outputs. |
| Refresh the same wallet and scan range | With saved history enabled, TxCheck verifies the checkpoint and scans new blocks. At the same tip it can refresh the UTXO status without walking the filters again. |
| Select a smaller address range | Fewer scripts to check. Any used receiving or change index outside the range is missed. |

Use **Start block 0** and include every used receiving and change index when you want the most thorough scan TxCheck can perform. Changing the wallet, node endpoint, address type, index range, or start block selects a separate checkpoint. A pruned node can only scan ranges for which it still has the necessary block data.

## Saved settings and incremental scans

Use **Settings → Save settings…** to save the Core connection, scan range and your storage preferences. Saving the extended public key or RPC password is opt-in for new configurations. On Windows, the settings and scan files are encrypted by Windows DPAPI for your Windows user in `%LOCALAPPDATA%\TxCheck`. On other platforms they stay in memory for the session. Existing Core settings, scan history and saved startup preferences carry over.

With history enabled, TxCheck saves each verified matching block and records consecutive nonmatching blocks together as Core finishes checking their filters. When you close or cancel a scan, TxCheck can resume after the last verified block. A filter request still running in Bitcoin Core may need to be repeated because Core returns the matching blocks when the request finishes. TxCheck verifies checkpoint hashes against your node before reusing them after a restart or a reorganization.

Completed scans also save their exposure results and last successful exposed-UTXO check. TxCheck keeps those results available while a newer scan is in progress. When the height is unchanged, it can still refresh output status against the node's current UTXO set and mempool.

With history enabled, **Scan / refresh wallet** also saves the scan setup, including a change to **Start block**. The existing preferences still control whether TxCheck saves the account key or RPC password. If you keep the account key out of saved settings, paste the same key again to see its history after reopening.

You can enable automatic wallet refresh in **Settings → Save settings…**. It requires an existing checkpoint and usable Bitcoin Core RPC credentials or a cookie file. For an extended-key scan, save the account key. For a Sparrow CSV scan, keep both exports accessible at their saved paths. If you move the files, import them again. When only checking the node connection, TxCheck does not query wallet scripts.

## Exposed UTXOs

The default **Exposed UTXOs** tab lists confirmed wallet outputs with public keys found visible on-chain that your node still reports as unspent. It checks for spends in the node’s mempool when determining availability and flags immature coinbase outputs. An empty result applies to the configured scan coverage and the time of the last check. Historical findings are in **Exposure history**.

- **Unspent funds** means the node still reports at least one available output under that exposed key.
- **Spend pending** means the node sees unconfirmed spends for the remaining outputs under the key.
- **Resolved** means the last successful check found no confirmed funds remaining under the key within the scan coverage. The public key and the historical entry remain visible. Later payments to the exposed address can bring the finding back to **Unspent funds**.
- **Not checked** means no UTXO status has been verified for that finding yet.

For Sparrow coin control, copy the **funding TXID** and match its output number (**Vout**) in Sparrow’s **UTXOs** tab. Use **Copy outpoint** for the combined `txid:vout`, **Copy address** to match the current address, or right-click a table cell to copy it. The TXID in the historical evidence table can belong to a transaction that already spent a coin. Use the separate UTXO list to identify funds that can still be moved.

You can choose several available outputs for one transaction if your wallet can sign them together and you are comfortable linking them publicly. Use separate transactions when you need separate signing, smaller batches, or privacy between groups of coins. Recheck the listed outputs in your wallet before spending.

Historical exposures are permanent. Public-key publication is normal in the supported spend types and by design for Taproot outputs. A finding alone does not require moving funds. TxCheck provides instructions and leaves signing and broadcasting to your wallet.

## Verify and build locally

Run `python -m unittest -v` for the derivation, transaction, storage and Bitcoin Core tests. Tests use public vectors and local node fixtures. Build on the target OS and architecture with the version of PyInstaller pinned in `requirements-build.txt`. [PyInstaller platform support](https://pyinstaller.org/en/stable/operating-mode.html)

### Windows x64

Use 64-bit Windows Python with Tkinter. Run these commands in PowerShell from the source directory.

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements-build.txt
.\Build-TxCheck.cmd .\.venv\Scripts\python.exe
Get-FileHash .\dist\TxCheck.exe -Algorithm SHA256
```

The build produces the unsigned `dist\TxCheck.exe`.

### macOS

Install [Python for macOS](https://www.python.org/downloads/macos/) with Tkinter. Use Python running natively on the target Mac (Apple silicon or Intel). From the source directory in Terminal, run the following and close the Tk test window when it opens.

```sh
python3 -m venv .venv
.venv/bin/python -m tkinter
.venv/bin/python -c 'import hashlib; hashlib.new("ripemd160")'
.venv/bin/python -m pip install -r requirements-build.txt
.venv/bin/python -m PyInstaller --clean --noconfirm --name TxCheck --onedir --windowed --noupx --specpath build app.py
open dist/TxCheck.app
```

The local build produces `dist/TxCheck.app`. GitHub releases do not include a signed or notarized macOS package.

### Linux

Build on the Linux distribution and CPU architecture you plan to run on. On Debian or Ubuntu, install the desktop Python and build prerequisites.

```sh
sudo apt install python3 python3-venv python3-tk binutils
```

From the source directory, run the following and close the Tk test window when it opens.

```sh
python3 -m venv .venv
.venv/bin/python -m tkinter
.venv/bin/python -c 'import hashlib; hashlib.new("ripemd160")'
.venv/bin/python -m pip install -r requirements-build.txt
.venv/bin/python -m PyInstaller --clean --noconfirm --name TxCheck --onedir --noupx --specpath build app.py
./dist/TxCheck/TxCheck
```

Keep the full `dist/TxCheck/` directory with its bundled libraries when moving the Linux build. Build files and local settings are ignored by Git. Keep wallet keys and RPC credentials out of the source tree.
