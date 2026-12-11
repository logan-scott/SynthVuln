#!/usr/bin/env python3
"""Cut the NVD CVE feeds down to the CVEs that name a catalog product.

Reads the NVD JSON 2.0 yearly feeds (downloaded and SHA-256-checked by
``integrations/nvd.py`` or any equivalent pull into one directory) and writes
one gzipped JSON-lines file: a first line ``{"meta": ...}`` recording the feeds
and the catalog, then one record per CVE whose NVD configurations mark a
catalog product (``configs/software_catalog.yaml``) vulnerable:

    {"id", "pub", "kev", "cvss", "conf"}

``pub`` is the publication date, ``kev`` the date CISA added the CVE to its
Known Exploited Vulnerabilities catalog (NVD's ``cisaExploitAdd``), ``cvss`` the
preferred score (NVD's own first, newest CVSS version first, then a secondary
source's), and ``conf`` the configurations that name a catalog product, with
vulnerable entries for other products dropped from OR nodes (they can never
match an asset built from the catalog). Rejected CVEs are left out.

Usage:
    python utils/build_nvd_slice.py --feeds data/inputs/nvd_feeds \
        --catalog configs/software_catalog.yaml --out data/inputs/nvd_slice.jsonl.gz
"""

from __future__ import annotations

import argparse
import gzip
import hashlib
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from src.inventory_model import Catalog, parse_cpe  # noqa: E402

_PREFERENCE = (("cvssMetricV31", "3.1"), ("cvssMetricV30", "3.0"), ("cvssMetricV40", "4.0"), ("cvssMetricV2", "2.0"))


def preferred_cvss(metrics: dict) -> dict | None:
    for nvd_own in (True, False):
        for key, version in _PREFERENCE:
            for m in metrics.get(key, []) or []:
                if (m.get("type") == "Primary") != nvd_own:
                    continue
                d = m.get("cvssData", {}) or {}
                score = d.get("baseScore")
                if score is None:
                    continue
                return {"v": version, "vec": d.get("vectorString"), "score": float(score),
                        "sev": d.get("baseSeverity") or m.get("baseSeverity"),
                        "type": m.get("type")}
    return None


def prune(configurations: list, keys: set[str]) -> list:
    kept = []
    for cfg in configurations:
        names_catalog = False
        nodes = []
        for node in cfg.get("nodes", []):
            entries = []
            for m in node.get("cpeMatch", []):
                f = parse_cpe(m.get("criteria", ""))
                k = f"{f.get('vendor')}:{f.get('product')}" if f else ""
                if m.get("vulnerable") and k in keys:
                    names_catalog = True
                if m.get("vulnerable") and k not in keys and node.get("operator", "OR") == "OR":
                    continue
                entries.append({x: m[x] for x in ("vulnerable", "criteria", "versionStartIncluding",
                                                  "versionStartExcluding", "versionEndIncluding",
                                                  "versionEndExcluding") if x in m})
            nodes.append({"operator": node.get("operator", "OR"), "negate": bool(node.get("negate")),
                          "cpeMatch": entries})
        if names_catalog:
            out = {"nodes": nodes}
            if "operator" in cfg:
                out["operator"] = cfg["operator"]
            kept.append(out)
    return kept


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--feeds", required=True, help="directory with nvdcve-2.0-YYYY.json.gz")
    ap.add_argument("--catalog", default="configs/software_catalog.yaml")
    ap.add_argument("--out", default="data/inputs/nvd_slice.jsonl.gz")
    args = ap.parse_args()

    catalog = Catalog(args.catalog)
    keys = catalog.product_keys()
    feeds = sorted(Path(args.feeds).glob("nvdcve-2.0-*.json.gz"))
    if not feeds:
        print(f"no feeds in {args.feeds}", file=sys.stderr)
        return 1
    feed_meta = []
    for f in feeds:
        meta = {}
        mfile = f.with_suffix("").with_suffix(".meta")
        if mfile.exists():
            meta = dict(line.split(":", 1) for line in mfile.read_text().splitlines() if ":" in line)
        feed_meta.append({"file": f.name, "gz_sha256": hashlib.sha256(f.read_bytes()).hexdigest(),
                          "json_sha256": meta.get("sha256", "").strip().lower(),
                          "last_modified": meta.get("lastModifiedDate", "").strip()})
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    n_in = n_out = 0
    with gzip.open(out, "wt", encoding="utf-8") as w:
        w.write(json.dumps({"meta": {"feeds": feed_meta, "catalog": str(args.catalog),
                                     "catalog_sha256": hashlib.sha256(Path(args.catalog).read_bytes()).hexdigest()}},
                           separators=(",", ":")) + "\n")
        for f in feeds:
            data = json.load(gzip.open(f, "rt", encoding="utf-8"))
            for item in data.get("vulnerabilities", []):
                cve = item["cve"]
                n_in += 1
                if cve.get("vulnStatus") == "Rejected" or not cve.get("configurations"):
                    continue
                conf = prune(cve["configurations"], keys)
                if not conf:
                    continue
                rec = {"id": cve["id"], "pub": cve.get("published", "")[:10],
                       "kev": cve.get("cisaExploitAdd"), "cvss": preferred_cvss(cve.get("metrics", {}) or {}),
                       "conf": conf}
                w.write(json.dumps(rec, separators=(",", ":")) + "\n")
                n_out += 1
            print(f"{f.name}: {n_out} kept of {n_in} read", flush=True)
    print(f"wrote {out} ({n_out} CVEs; sha256 {hashlib.sha256(out.read_bytes()).hexdigest()})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
