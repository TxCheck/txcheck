"""Tie historical exposure evidence to coins the wallet can still spend."""

from dataclasses import asdict, dataclass
from datetime import datetime, timezone

from transactions import PendingSpend, exposure_key
from wallet import P2PK, TAPROOT, address_for


@dataclass(frozen=True)
class ReviewedOutput:
    txid: str
    index: int
    sats: int
    path: str
    profile: str
    address: str
    maturity_height: int

    @property
    def outpoint(self):
        return f"{self.txid}:{self.index}"

    @property
    def exposure(self):
        if self.profile in (P2PK, TAPROOT):
            return "Public by design"
        return "Exposed by a spend"


@dataclass(frozen=True)
class CoinReview:
    summary: str
    instructions: str
    outputs: tuple = ()
    error: str = ""
    resolutions: tuple = ()


@dataclass(frozen=True)
class Resolution:
    path: str
    taproot: bool
    unspent: int
    pending: int

    @property
    def label(self):
        if self.unspent:
            return "Unspent funds"
        return "Spend pending" if self.pending else "Resolved"


@dataclass(frozen=True)
class CheckedReview:
    review: CoinReview
    height: int
    checked_at: str

    @classmethod
    def now(cls, review, height):
        return cls(review, height, datetime.now(timezone.utc).isoformat(timespec="seconds"))

    def record(self):
        return asdict(self)

    @classmethod
    def from_snapshot(cls, snapshot):
        record = snapshot.get("utxo_review")
        if record is None:
            return None
        review = record["review"]
        return cls(
            CoinReview(review["summary"], review["instructions"],
                       tuple(ReviewedOutput(**row) for row in review["outputs"]),
                       resolutions=tuple(Resolution(**row) for row in review.get("resolutions", []))),
            record["height"], record["checked_at"],
        )

    def seen_at(self):
        timestamp = datetime.fromisoformat(self.checked_at).astimezone()
        return f"{timestamp:%Y-%m-%d %H:%M %Z} · block {self.height:,}"


def guidance(exposures, outputs, tip, error=None):
    context = (
        "A public key revealed in a normal spend does not expose your private key. "
        "Moving a coin cannot erase the historical disclosure. "
        "A finding requires no transfer by itself."
    )
    if error:
        return CoinReview("Unspent-output check failed. Refresh before deciding what to move.",
                          f"{error}\n\n{context}", error=error)

    rows = []
    counts = {exposure_key(row.path, row.profile): [0, 0] for row in exposures}
    for coin in outputs:
        funding = coin.funding
        key = exposure_key(funding.entry.path, funding.entry.profile)
        tally = counts.setdefault(key, [0, 0])
        if isinstance(coin, PendingSpend):
            tally[1] += 1
            continue
        tally[0] += 1
        maturity = funding.height + 99 if funding.coinbase and tip.height < funding.height + 99 else 0
        rows.append(ReviewedOutput(
            funding.txid, funding.index, coin.sats, funding.entry.path, funding.entry.profile,
            address_for(funding.entry, tip.chain), maturity,
        ))
    rows.sort(key=lambda row: (row.profile in (P2PK, TAPROOT), bool(row.maturity_height), row.txid, row.index))
    resolutions = tuple(Resolution(*key, *counts[key]) for key in sorted(counts))
    pending = sum(resolution.pending for resolution in resolutions)
    pending_note = ""
    if pending:
        pending_note = f" {pending:,} exposed output{'s have' if pending != 1 else ' has'} a pending spend."
    if not rows:
        message = "Wait for the pending spend to confirm, then refresh." if pending else (
            "Nothing to move for key exposure within this scan."
        )
        return CoinReview(
            "No confirmed UTXOs with exposed keys are available to move." + pending_note,
            f"{message}\n\n{context}", resolutions=resolutions,
        )

    ready = sum(not row.maturity_height for row in rows)
    waiting = len(rows) - ready
    description = (
        f"{len(rows):,} confirmed UTXO{'s use' if len(rows) != 1 else ' uses'} a public key visible on-chain."
    )
    if waiting:
        description += f" {waiting:,} still immature."
    description += pending_note
    text = [context]
    text.append(
        "If you want to move funds away from previously revealed keys, choose the outputs marked Exposed by a spend. "
    )
    if any(row.profile in (P2PK, TAPROOT) for row in exposures):
        text.append(
            "An output marked Public by design holds a public key directly in its script. "
            "If your goal is to keep the receiving key off-chain until you spend, use a fresh native SegWit "
            "(P2WPKH) destination you control."
        )
    if ready == 1:
        text.append("One confirmed output with a visible key can be moved in one transaction.")
    elif ready > 1:
        text.append(
            f"One transaction can spend all {ready:,} available outputs together if your wallet can select and sign "
            "every input. Use separate transactions for separate signing, wallet limits, or to avoid publicly "
            "linking different groups of coins. Use a different fresh destination address for each private batch."
        )
    if waiting:
        text.append("Wait for immature coinbase outputs to reach the block shown before including them in a transaction.")
    text.append(
        "In Sparrow, go to UTXOs and match the funding TXID and output number from the table. "
        "The amount and exposed address can help you confirm the match. Select the matching rows, "
        "then choose Send Selected. In Pay to, enter a fresh receiving address you control. "
        "Use Max to send the selected balance minus the fee. Verify the inputs, destination, and fee before signing."
    )
    return CoinReview(description, "\n\n".join(text), tuple(rows), resolutions=resolutions)
