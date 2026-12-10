#!/usr/bin/env python3
"""Calibrate internet exposure probabilities per asset type to measured data.

The per-type probabilities in the scenario configs are derived here, so the set
of internet-exposed assets reproduces what attack-surface measurements report:

1. Composition: the Unit 42 2024 Attack Surface Threat Research (Palo Alto
   Networks, Aug. 14, 2024; 265 organizations, 12 months; Figure 2) splits
   internet-facing exposures into IT & security infrastructure 25.6%, remote
   access services 23.9%, business operations applications 23.4%, web
   frameworks 12.7%, insecure file sharing 3.0%, IoT and embedded devices 1.8%,
   databases 0.6%, and cross-cutting issue types (uncategorized 3.6%,
   unpatched/misconfigured/end-of-life 2.6%, weak cryptography 2.1%, potential
   regulatory violation 0.7%). The cross-cutting 9.0% occurs on assets of every
   role and IoT has no asset type here, so both are left out and the role
   shares are renormalized.
2. Scale: Rapid7's Industry Cyber-Exposure Reports give the average public
   attack surface of a large company as 29 (ASX 200) to 88 (Deutsche Boerse
   Prime Standard 320) servers and devices. The enterprise scenario (5,000
   assets) is calibrated to 88: with every VPN server exposed (below), 29 or
   any total below 63 would put more than the measured share of exposures in
   IT & security infrastructure.
3. Fixed by evidence rather than by the mix:
   - user devices (desktop, laptop, workstation, mobile) are not reachable
     from the internet: NAT fronts over 90% of residential lines (Maier et al.,
     PAM 2011; Kreibich et al., IMC 2010) and 94% of cellular sessions
     (Richter et al., IMC 2016), and the Fortune 500 exposed about one RDP
     service per 72,000 employees on their own address space (Rapid7 2021 ICER);
   - VPN servers are exposed by design (Verizon 2025 DBIR; the 2025 joint
     edge-device guidance of the Five Eyes cyber agencies).
4. Location: classified networks are air-gapped, so their multiplier is 0; no
   measurement supports a different exposure for the other locations, so
   theirs is 1.

Within each Unit 42 category, every asset type not fixed by evidence gets the
same probability, set so the category's expected count in the calibration
inventory matches its share of the total. The same per-type probabilities then
apply to every scenario: exposure is a property of an asset's role, so a
smaller organization exposes fewer assets.

Usage:
    python utils/calibrate_exposure.py --assets scenario_enterprise_assets.json
"""

import argparse
import json
import sys
from collections import Counter

UNIT42_2024 = {
    "it_security_infrastructure": 25.6,
    "remote_access": 23.9,
    "business_applications": 23.4,
    "web_framework": 12.7,
    "file_sharing": 3.0,
    "databases": 0.6,
}
CATEGORY = {
    # routers, firewalls, VPNs, other core networking and security appliances,
    # and infrastructure protocols (Unit 42's description of the category)
    "VPN server": "it_security_infrastructure",
    "Firewall": "it_security_infrastructure",
    "Router": "it_security_infrastructure",
    "Switch": "it_security_infrastructure",
    "Load balancer": "it_security_infrastructure",
    "Proxy server": "it_security_infrastructure",
    "DNS server": "it_security_infrastructure",
    "DHCP server": "it_security_infrastructure",
    "Kubernetes cluster": "it_security_infrastructure",
    # hosts reached over RDP, SSH, VNC or Telnet
    "Server": "remote_access",
    "Virtual machine": "remote_access",
    "Virtualization server": "remote_access",
    "Terminal server": "remote_access",
    "Mainframe": "remote_access",
    "Desktop": "remote_access",
    "Laptop": "remote_access",
    "Workstation": "remote_access",
    "Mobile device": "remote_access",
    # line-of-business, mail and sign-in applications
    "Application server": "business_applications",
    "Mail server": "business_applications",
    "Identity server": "business_applications",
    # web servers and the workloads that serve web content
    "Webserver": "web_framework",
    "Container": "web_framework",
    "Serverless": "web_framework",
    "Storage server": "file_sharing",
    "File server": "file_sharing",
    "Print server": "file_sharing",
    "Database server": "databases",
}
FIXED = {
    "Desktop": 0.0,
    "Laptop": 0.0,
    "Workstation": 0.0,
    "Mobile device": 0.0,
    "VPN server": 1.0,
}
SCALE = 88  # exposed assets in the 5,000-asset calibration inventory (Rapid7)
LOCATION = {"Classified": 0.0}  # every other location: 1.0


def calibrate(type_counts: Counter, scale: float = SCALE) -> dict:
    """Per-type exposure probability for every type in CATEGORY."""
    total_share = sum(UNIT42_2024.values())
    probs = dict(FIXED)
    for cat, share in UNIT42_2024.items():
        target = scale * share / total_share
        types = [t for t, c in CATEGORY.items() if c == cat]
        fixed = sum(type_counts[t] * FIXED[t] for t in types if t in FIXED)
        free = [t for t in types if t not in FIXED]
        n_free = sum(type_counts[t] for t in free)
        if fixed > target + 1e-9:
            raise ValueError(f"{cat}: fixed exposure {fixed} exceeds its target {target:.2f}")
        p = (target - fixed) / n_free if n_free else 0.0
        if p > 1.0:
            raise ValueError(f"{cat}: needs p={p:.3f} > 1")
        for t in free:
            probs[t] = round(p, 4)
    return dict(sorted(probs.items()))


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--assets", required=True, help="calibration inventory (enterprise scenario)")
    ap.add_argument("--scale", type=float, default=SCALE)
    args = ap.parse_args()
    with open(args.assets, "r", encoding="utf-8") as f:
        assets = json.load(f)
    counts = Counter(a["type"] for a in assets)
    unknown = set(counts) - set(CATEGORY)
    if unknown:
        print(f"ERROR: asset types without a category: {sorted(unknown)}", file=sys.stderr)
        return 1
    probs = calibrate(counts, args.scale)
    print("asset_internet_exposure_base:")
    for t, p in probs.items():
        print(f"  {t}: {p}")
    print("location_exposure_multiplier (all others 1.0):", LOCATION)
    expected = Counter()
    for a in assets:
        expected[CATEGORY[a["type"]]] += probs[a["type"]] * LOCATION.get(a["location"], 1.0)
    total = sum(expected.values())
    print(f"expected exposed in {args.assets}: {total:.1f} of {len(assets)}")
    for cat, v in expected.most_common():
        print(f"  {cat}: {v:.1f} ({v / total:.1%})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
