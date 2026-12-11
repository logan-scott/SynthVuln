#!/usr/bin/env python3
"""Check a realistic inventory against its catalog and against measured data.

Reports, as Markdown:
  * operating systems by asset type, and any server type on a client OS or the
    reverse (should be none), and any asset patched through a date before its OS
    was released (should be none);
  * findings per asset by platform next to the medians Cyentia and Kenna
    measured (Prioritization to Prediction Vol. 5, Figure 23: Microsoft 119.1,
    Mac 31.7, Linux/Unix 7.5, appliances 3.6 open vulnerabilities per asset in
    a month) and the share of assets with an open CVE in CISA's KEV catalog
    next to the share with an open high-risk vulnerability (71.6%, 31.4%,
    40.8%, 30.5%);
  * findings whose software platform contradicts the CVE's configuration
    (should be none: matching checks target platform);
  * network zones, internet exposure, and the entry points an outside
    attacker could use (internet-exposed, a port open, a finding usable over
    the network with no privileges or user action that CVSS rates high for
    confidentiality or integrity).

Usage:
    python utils/validate_inventory.py --config configs/scenario_government.yaml \
        --assets A.json --findings F.jsonl.gz [--out report.md]
"""

from __future__ import annotations

import argparse
import json
import statistics
import sys
from collections import Counter, defaultdict
from datetime import date
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import yaml  # noqa: E402

from src.inventory_model import load_model  # noqa: E402
from src.scenario_builder import read_findings  # noqa: E402

P2P5 = {  # Figure 23: median vulnerabilities per asset; % assets with an open high-risk vulnerability
    "windows": (119.1, 71.6), "macos": (31.7, 31.4), "linux_unix": (7.5, 40.8), "appliance": (3.6, 30.5),
}
SERVER_TYPES = {"Server", "Webserver", "Database server", "Application server", "Mail server", "DNS server",
                "DHCP server", "Identity server", "File server", "Storage server", "Print server",
                "Terminal server", "Virtualization server", "Virtual machine", "Proxy server"}
CLIENT_TYPES = {"Desktop", "Laptop", "Workstation"}


def vector(cvss: dict | None) -> dict:
    if not cvss or not cvss.get("vec"):
        return {}
    parts = cvss["vec"].split("/")
    if parts[0].startswith("CVSS:"):
        parts = parts[1:]
    return dict(p.split(":", 1) for p in parts if ":" in p)


def outside_foothold(cvss: dict | None) -> bool:
    v = vector(cvss)
    if not v:
        return False
    if (cvss or {}).get("v") == "2.0":
        return v.get("AV") == "N" and v.get("Au") == "N" and "C" in (v.get("C"), v.get("I"))
    ui = v.get("UI")
    return v.get("AV") == "N" and v.get("PR") == "N" and ui == "N" and \
        "H" in (v.get("C", v.get("VC")), v.get("I", v.get("VI")))


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--config", required=True)
    ap.add_argument("--assets", required=True)
    ap.add_argument("--findings", required=True)
    ap.add_argument("--out", default="")
    args = ap.parse_args()

    cfg = yaml.safe_load(Path(args.config).read_text())
    ri = cfg["realistic_inventory"]
    model = load_model(ROOT / ri["catalog"], ROOT / ri["nvd_slice"], date.fromisoformat(str(ri["snapshot_date"])))
    nvd = model.nvd
    assets = json.loads(Path(args.assets).read_text())
    by_uuid = {a["uuid"]: a for a in assets}
    plat = {a["uuid"]: model.lag_class(model.catalog.os[a["os_catalog_id"]]) for a in assets}

    n_true: Counter = Counter()
    kev: set[str] = set()
    door_flaw: set[str] = set()
    mismatch = 0
    n_fp = 0
    for f in read_findings(args.findings):
        if f["is_false_positive"]:
            n_fp += 1
            continue
        u = f["asset_uuid"]
        n_true[u] += 1
        rec = nvd.records[nvd.by_id[f["cve_id"]]]
        if rec.kev and rec.kev <= str(model.snapshot):
            kev.add(u)
        if outside_foothold(rec.cvss):
            door_flaw.add(u)
        tsw = f["software_cpe"].split(":")[10]
        os_plat = model.catalog.os[by_uuid[u]["os_catalog_id"]].platform
        if tsw not in ("*", "-") and os_plat in ("windows", "linux", "macos") and tsw != os_plat:
            mismatch += 1

    lines = [f"# Inventory check: {Path(args.assets).name}", "",
             f"Snapshot {model.snapshot}; {len(assets)} assets; {sum(n_true.values()):,} true findings, "
             f"{n_fp:,} false positives.", ""]
    lines += ["## Operating systems by asset type", "", "| Type | n | OS (count) |", "|---|---|---|"]
    by_type = defaultdict(Counter)
    for a in assets:
        by_type[a["type"]][a["os_catalog_id"]] += 1
    for t, c in sorted(by_type.items(), key=lambda kv: -sum(kv[1].values())):
        lines.append(f"| {t} | {sum(c.values())} | " + ", ".join(f"{k} {v}" for k, v in c.most_common()) + " |")
    wrong = [a for a in assets if (a["type"] in SERVER_TYPES and "client" in model.catalog.os[a["os_catalog_id"]].classes
                                   and "server" not in model.catalog.os[a["os_catalog_id"]].classes)
             or (a["type"] in CLIENT_TYPES and "server" in model.catalog.os[a["os_catalog_id"]].classes
                 and "client" not in model.catalog.os[a["os_catalog_id"]].classes)]
    lines += ["", f"Assets whose OS class contradicts their role: {len(wrong)}.", ""]
    early = [a for a in assets if model.catalog.os[a["os_catalog_id"]].released is not None
             and date.fromisoformat(a["os_patched_through"]) < model.catalog.os[a["os_catalog_id"]].released]
    lines += [f"Assets patched through a date before their OS was released: {len(early)}.", ""]

    lines += ["## Findings per asset against measured data", "",
              "| Platform | Assets | Median findings | Mean | P2P5 median | With a KEV CVE | P2P5 with a high-risk vuln |",
              "|---|---|---|---|---|---|---|"]
    groups = defaultdict(list)
    for a in assets:
        groups[plat[a["uuid"]]].append(a["uuid"])
    for p, us in sorted(groups.items()):
        v = [n_true.get(u, 0) for u in us]
        ref = P2P5.get(p)
        share = 100.0 * sum(1 for u in us if u in kev) / len(us)
        lines.append(f"| {p} | {len(us)} | {statistics.median(v):,.0f} | {statistics.mean(v):,.0f} | "
                     f"{ref[0] if ref else '-'} | {share:.0f}% | {str(ref[1]) + '%' if ref else '-'} |")
    lines += ["", "P2P5 measured 2019-2020 scan data; CVE volume has grown several-fold since (NVD lists "
              "about 1,000 Windows CVEs a month in late 2026), so higher counts are expected. KEV membership "
              "is a narrower test than P2P5's 'high-risk' (any known exploit).", ""]
    lines += ["## Platform consistency", "",
              f"Findings on Windows, Linux or macOS hosts whose software CPE names another target platform: {mismatch}.", ""]

    zones = Counter(a["network_zone"] for a in assets)
    exposed = [a for a in assets if a["internet_exposed"]]
    doors = [a for a in exposed if a.get("open_ports") and a["uuid"] in door_flaw]
    lines += ["## Zones, exposure and entry points", "",
              "Zones: " + ", ".join(f"{k} {v}" for k, v in sorted(zones.items())) + ".", "",
              f"Internet-facing assets: {len(exposed)} (" + ", ".join(
                  f"{k} {v}" for k, v in Counter(a['type'] for a in exposed).most_common()) + ").", "",
              f"Entry points (internet-facing, a port open, a network flaw needing no privileges or user "
              f"action with high confidentiality or integrity impact): {len(doors)} (" + ", ".join(
                  f"{k} {v}" for k, v in Counter(a['type'] for a in doors).most_common()) + ").", ""]
    text = "\n".join(lines)
    if args.out:
        Path(args.out).write_text(text + "\n", encoding="utf-8")
    print(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
