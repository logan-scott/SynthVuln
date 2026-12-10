#!/usr/bin/env python3
"""Re-draw internet exposure in an existing asset file.

Before the generator read the scenario configs' exposure tables (they are named
internet_exposure_probabilities and location_exposure_multipliers there, while
the generator looked only for asset_internet_exposure_base and
location_exposure_multiplier), every asset in a scenario was drawn as exposed
with the default probability, whatever its type or location.

This tool re-draws ``internet_exposed`` and ``public_ip`` for every asset of an
existing file with the configured tables and leaves every other field as it is.
Findings depend only on installed software, so findings generated for the file
stay valid. The draws use their own random stream, seeded from the config's
random_seed, so the result is reproducible.

Usage:
    python utils/redraw_exposure.py --config configs/scenario_government.yaml \\
        --input scenario_government_assets.json --output scenario_government_assets.json
"""

import argparse
import json
import os
import random
import sys
from collections import Counter

sys.path.append(os.path.join(os.path.dirname(__file__), '..'))
sys.path.append(os.path.join(os.path.dirname(__file__), '..', 'src'))

from asset_generator import AssetGenerator  # noqa: E402


def redraw(generator: AssetGenerator, assets: list, seed) -> list:
    """Return the assets with exposure and public IP re-drawn; other fields kept."""
    # select_public_ip draws from the module-level generator, so seed that one
    # with a stream of its own (a str seed is hashed deterministically).
    random.seed(f"{seed}:internet-exposure")
    out = []
    for asset in assets:
        asset = dict(asset)
        exposed = generator.draw_internet_exposure(asset['type'], asset['location'])
        asset['internet_exposed'] = exposed
        asset['public_ip'] = generator.select_public_ip(asset['location']) if exposed else None
        out.append(asset)
    return out


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split('\n\n')[0])
    parser.add_argument('--config', required=True, help='scenario config the file was generated with')
    parser.add_argument('--input', required=True, help='asset JSON file to read')
    parser.add_argument('--output', required=True, help='asset JSON file to write')
    args = parser.parse_args()

    generator = AssetGenerator(args.config)
    seed = generator.config.get('random_seed')
    if seed is None:
        print('ERROR: the config sets no random_seed, so the draw would not be reproducible',
              file=sys.stderr)
        return 1
    with open(args.input, 'r', encoding='utf-8') as f:
        assets = json.load(f)
    new = redraw(generator, assets, seed)
    with open(args.output, 'w', encoding='utf-8') as f:
        json.dump(new, f, indent=2, ensure_ascii=False)

    before = sum(1 for a in assets if a['internet_exposed'])
    after = Counter(a['type'] for a in new if a['internet_exposed'])
    print(f"{args.input}: {len(new)} assets, exposed {before} -> {sum(after.values())}")
    for asset_type, count in after.most_common():
        print(f"  {asset_type}: {count}")
    return 0


if __name__ == '__main__':
    sys.exit(main())
