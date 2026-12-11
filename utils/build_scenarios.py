#!/usr/bin/env python3
"""Build one realistic scenario inventory: assets and every finding.

The scenario config must enable ``realistic_inventory``. The inventory is a
function of the config, the seed and the committed inputs (software catalog
and NVD slice): the same command writes byte-identical files.

Usage:
    python utils/build_scenarios.py --config configs/scenario_government.yaml \
        --seed 98765 --count 500 \
        --assets out/scenario_government_assets.json \
        --findings out/scenario_government_findings.jsonl.gz
"""

from __future__ import annotations

import argparse
import hashlib
import json
import random
import statistics
import sys
from collections import Counter, defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "src"))

from asset_generator import AssetGenerator  # noqa: E402
from src.scenario_builder import generate_findings, write_findings  # noqa: E402


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--config", required=True)
    ap.add_argument("--seed", type=int, default=None, help="overrides the config's random_seed")
    ap.add_argument("--count", type=int, default=None, help="assets (default: the config's default_asset_count)")
    ap.add_argument("--assets", required=True, help="asset JSON file to write")
    ap.add_argument("--findings", required=True, help="findings JSON-lines file to write (.gz to compress)")
    args = ap.parse_args()

    gen = AssetGenerator(args.config, seed=args.seed)
    if gen.inventory_model is None:
        print("ERROR: the config does not enable realistic_inventory", file=sys.stderr)
        return 1
    seed = gen.random_seed
    if seed is None:
        print("ERROR: no seed (config random_seed or --seed): the inventory would not be reproducible",
              file=sys.stderr)
        return 1
    count = args.count or gen.default_asset_count
    random.seed(seed)  # the asset draws use the module generator
    assets = gen.generate_assets(count)
    out_assets = Path(args.assets)
    out_assets.parent.mkdir(parents=True, exist_ok=True)
    out_assets.write_text(json.dumps(assets, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")

    fc = gen.config.get("findings_config", {}) or {}
    det = float(fc.get("detection_probability", 0.85))
    fpr = float(fc.get("false_positive_rate", 0.05))
    tools = list(fc.get("detection_tools") or ["Nessus"])
    rng = random.Random(f"{seed}:findings")
    per_asset: dict[str, int] = defaultdict(int)

    def counted(stream):
        for f in stream:
            if not f["is_false_positive"]:
                per_asset[f["asset_uuid"]] += 1
            yield f

    n = write_findings(counted(generate_findings(assets, gen.inventory_model, rng, det, fpr, tools)),
                       args.findings)

    # Summary
    model = gen.inventory_model
    lag_class = {a["uuid"]: model.lag_class(model.catalog.os[a["os_catalog_id"]]) for a in assets}
    by_class: dict[str, list[int]] = defaultdict(list)
    for a in assets:
        by_class[lag_class[a["uuid"]]].append(per_asset.get(a["uuid"], 0))
    print(f"{args.config} seed {seed}: {len(assets)} assets, {n} findings "
          f"({sum(per_asset.values())} true), snapshot {model.snapshot}")
    for c, v in sorted(by_class.items()):
        print(f"  {c:11s} assets {len(v):4d}  median true findings {statistics.median(v):7.0f}  mean {statistics.mean(v):7.0f}")
    zones = Counter(a["network_zone"] for a in assets)
    exposed = Counter(a["type"] for a in assets if a["internet_exposed"])
    print(f"  zones {dict(sorted(zones.items()))}; internet-exposed {sum(exposed.values())}: {dict(exposed.most_common())}")
    print(f"  sha256 {out_assets.name} {sha256(out_assets)}")
    print(f"  sha256 {Path(args.findings).name} {sha256(Path(args.findings))}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
