"""Findings for realistic inventories: every CVE a scanner would report.

Under ``realistic_inventory`` an asset's findings are complete: every CVE whose
NVD configuration the asset's installed software satisfies at its patch level
(``inventory_model.match_asset``), published before the snapshot date. A scanner
misses each with probability ``1 - detection_probability`` and adds false
positives at ``false_positive_rate`` of what it reports, drawn from the CVEs of
the asset's own products that do not apply to it (a fixed flaw reported as
open). Draws come from the caller's ``random.Random``.

Findings are written as JSON lines (gzip-compressed when the path ends in
``.gz``): an inventory of 500 assets carries hundreds of thousands of them.
"""

from __future__ import annotations

import gzip
import json
import uuid
from datetime import date, timedelta
from pathlib import Path
from typing import Iterable

from src.inventory_model import InventoryModel, format_cpe, match_asset


def _uuid(rng) -> str:
    return str(uuid.UUID(int=rng.getrandbits(128), version=4))


def _first_detected(pub: date, snapshot: date, rng) -> date:
    """The first scan after publication: within a week (weekly scanning)."""
    return min(snapshot, pub + timedelta(days=rng.randint(0, 7)))


def _record(asset: dict, rec, item, rng, tools: list[str], snapshot: date, false_positive: bool) -> dict:
    cvss = rec.cvss or {}
    first = (snapshot - timedelta(days=rng.randint(0, 30))) if false_positive else _first_detected(rec.pub, snapshot, rng)
    return {
        "finding_id": _uuid(rng),
        "asset_uuid": asset["uuid"],
        "detection_tool": rng.choice(tools),
        "is_false_positive": false_positive,
        "cpe_matched": True,
        "cve_id": rec.id,
        "severity": cvss.get("sev") or "UNKNOWN",
        "base_score": float(cvss.get("score") or 0.0),
        "cvss_version": cvss.get("v"),
        "software_cpe": format_cpe(item.fields),
        "published": rec.pub.isoformat(),
        "first_detected": first.isoformat(),
        "last_detected": snapshot.isoformat(),
    }


def generate_findings(assets: list[dict], model: InventoryModel, rng, detection_probability: float,
                      false_positive_rate: float, tools: list[str]) -> Iterable[dict]:
    """Yield every finding for ``assets`` in asset order, CVE ids sorted per asset."""
    nvd, snapshot = model.nvd, model.snapshot
    fp_odds = false_positive_rate / (1.0 - false_positive_rate) if false_positive_rate < 1 else 0.0
    for asset in assets:
        prof = model.profile_from_asset(asset)
        hits = match_asset(prof, nvd, snapshot)
        n_true = 0
        for cve_id in sorted(hits):
            if rng.random() >= detection_probability:
                continue
            n_true += 1
            yield _record(asset, nvd.records[nvd.by_id[cve_id]], hits[cve_id], rng, tools, snapshot, False)
        n_fp = sum(1 for _ in range(n_true) if rng.random() < fp_odds)
        if not n_fp:
            continue
        keys = prof.by_key()
        pool: dict[str, object] = {}
        for k, items in keys.items():
            for ri, _ in nvd.index.get(k, ()):
                r = nvd.records[ri]
                if r.pub < snapshot and r.id not in hits and r.id not in pool:
                    pool[r.id] = items[0]
        ids = sorted(pool)
        for cve_id in rng.sample(ids, min(n_fp, len(ids))):
            yield _record(asset, nvd.records[nvd.by_id[cve_id]], pool[cve_id], rng, tools, snapshot, True)


def write_findings(findings: Iterable[dict], path: str | Path) -> int:
    """Write findings as JSON lines (gzip when ``path`` ends in .gz); return the count."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    n = 0
    if path.suffix == ".gz":
        # mtime=0 and no file name keep the gzip header, and so the hash, reproducible
        with open(path, "wb") as raw, gzip.GzipFile(filename="", mode="wb", fileobj=raw, mtime=0) as fh:
            for f in findings:
                fh.write((json.dumps(f, separators=(",", ":")) + "\n").encode("utf-8"))
                n += 1
        return n
    with open(path, "w", encoding="utf-8") as fh:
        for f in findings:
            fh.write(json.dumps(f, separators=(",", ":")) + "\n")
            n += 1
    return n


def read_findings(path: str | Path) -> Iterable[dict]:
    """Read findings written by ``write_findings`` (or a JSON array file)."""
    path = Path(path)
    opener = gzip.open if path.suffix == ".gz" else open
    with opener(path, "rt", encoding="utf-8") as fh:
        first = fh.read(1)
        fh.seek(0)
        if first == "[":
            yield from json.load(fh)
            return
        for line in fh:
            if line.strip():
                yield json.loads(line)
