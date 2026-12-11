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

With ``--cvelist`` (a CVE List bulk release from github.com/CVEProject/cvelistV5),
a CVE that NVD gives no configurations takes them from the affected products
its assigner listed in the CVE List (``src/cna_fill.py``), marked
``"src": "cna"``, with the CVE List's score where NVD has none.

Usage:
    python utils/build_nvd_slice.py --feeds data/inputs/nvd_feeds \
        --cvelist data/inputs/cvelist/2026-12-11_all_CVEs_at_midnight.zip.zip \
        --catalog configs/software_catalog.yaml --out data/inputs/nvd_slice.jsonl.gz
"""

from __future__ import annotations

import argparse
import gzip
import hashlib
import json
import shutil
import sys
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import yaml  # noqa: E402

from src import cna_fill  # noqa: E402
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


_CNA_METRICS = (("cvssV3_1", "3.1"), ("cvssV3_0", "3.0"), ("cvssV4_0", "4.0"), ("cvssV2_0", "2.0"))


def cvelist_cvss(record: dict) -> dict | None:
    """The CVE List record's score: the assigner's, then an ADP's (newest version first)."""
    containers = record.get("containers", {}) or {}
    sources = [containers.get("cna", {}) or {}] + list(containers.get("adp", []) or [])
    for src in sources:
        for key, version in _CNA_METRICS:
            for m in src.get("metrics", []) or []:
                d = m.get(key)
                if d and d.get("baseScore") is not None:
                    return {"v": version, "vec": d.get("vectorString"), "score": float(d["baseScore"]),
                            "sev": d.get("baseSeverity"), "type": "CVE List"}
    return None


def open_cvelist(path: Path) -> tuple[zipfile.ZipFile, dict]:
    """The CVE List archive (the release's outer zip holds cves.zip) and its provenance."""
    outer = zipfile.ZipFile(path)
    meta = {"file": path.name, "sha256": hashlib.sha256(path.read_bytes()).hexdigest()}
    if outer.namelist() == ["cves.zip"]:
        inner = path.parent / "cves.zip"
        if not inner.exists() or inner.stat().st_size != outer.getinfo("cves.zip").file_size:
            with outer.open("cves.zip") as src, open(inner, "wb") as dst:
                shutil.copyfileobj(src, dst, 1 << 20)
        meta["inner_sha256"] = hashlib.sha256(inner.read_bytes()).hexdigest()
        return zipfile.ZipFile(inner), meta
    return outer, meta


def cvelist_record(z: zipfile.ZipFile, names: set[str], cve_id: str) -> dict | None:
    year, num = cve_id.split("-")[1], int(cve_id.split("-")[2])
    path = f"cves/{year}/{num // 1000}xxx/{cve_id}.json"
    return json.loads(z.read(path)) if path in names else None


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
    ap.add_argument("--cvelist", default="", help="CVE List bulk release zip (cvelistV5)")
    args = ap.parse_args()

    catalog = Catalog(args.catalog)
    keys = catalog.product_keys()
    rules = cna_fill.load_rules(yaml.safe_load(Path(args.catalog).read_text()).get("cna_products", []))
    unknown = sorted({f"{r.cpe_vendor}:{r.cpe_product}" for r in rules} - keys)
    if unknown:
        print(f"cna_products name products not in the catalog: {unknown}", file=sys.stderr)
        return 1
    cvelist, cvelist_meta, names = None, None, set()
    if args.cvelist:
        cvelist, cvelist_meta = open_cvelist(Path(args.cvelist))
        names = set(cvelist.namelist())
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
        meta = {"feeds": feed_meta, "catalog": str(args.catalog),
                "catalog_sha256": hashlib.sha256(Path(args.catalog).read_bytes()).hexdigest()}
        if cvelist_meta:
            meta["cvelist"] = cvelist_meta
        w.write(json.dumps({"meta": meta}, separators=(",", ":")) + "\n")
        n_cna = 0
        for f in feeds:
            data = json.load(gzip.open(f, "rt", encoding="utf-8"))
            for item in data.get("vulnerabilities", []):
                cve = item["cve"]
                n_in += 1
                if cve.get("vulnStatus") == "Rejected":
                    continue
                cvss = preferred_cvss(cve.get("metrics", {}) or {})
                extra = {}
                if cve.get("configurations"):
                    conf = prune(cve["configurations"], keys)
                elif cvelist is not None:
                    record = cvelist_record(cvelist, names, cve["id"])
                    conf = cna_fill.configurations(record, rules) if record else []
                    if conf:
                        extra = {"src": "cna"}
                        cvss = cvss or cvelist_cvss(record)
                        n_cna += 1
                else:
                    conf = []
                if not conf:
                    continue
                rec = {"id": cve["id"], "pub": cve.get("published", "")[:10],
                       "kev": cve.get("cisaExploitAdd"), "cvss": cvss, "conf": conf, **extra}
                w.write(json.dumps(rec, separators=(",", ":")) + "\n")
                n_out += 1
            print(f"{f.name}: {n_out} kept of {n_in} read", flush=True)
    print(f"wrote {out} ({n_out} CVEs, {n_cna} of them from the CVE List; "
          f"sha256 {hashlib.sha256(out.read_bytes()).hexdigest()})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
