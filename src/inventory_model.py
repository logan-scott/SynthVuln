"""Realistic operating systems, installed software and findings for SynthVuln.

Used when a scenario config has a ``realistic_inventory`` block. Three pieces:

* **Software.** Each asset gets an operating system that fits its role (a
  server runs a server OS, a VPN gateway runs an appliance OS) and the
  software its role needs, drawn from ``configs/software_catalog.yaml``. Every
  item is named by its NVD CPE vendor and product.

* **Patch level.** Each asset is patched through one date: the snapshot date
  minus a lag drawn from the remediation curve measured for its platform
  (catalog ``patch_lag``). For a product whose NVD configurations give version
  ranges, the installed version is the newest fixed version NVD shows released
  by that date in the asset's release line; for a product NVD names only by
  edition, the asset is taken to carry every CVE for that edition published
  after that date. Patches stop at a product's end of support.

* **Findings.** A CVE applies to an asset when one of its NVD configurations is
  satisfied by the asset's CPEs: a vulnerable entry matches an installed
  product (version range, or edition and publication date) and every platform
  entry the configuration requires ("running on Windows", a vendor's hardware)
  matches the asset. A finding is every such CVE published before the
  snapshot date (a scan that day sees CVEs published up to the day before;
  that day's EPSS release scores the same set), each reported with the
  scanner's detection probability.

All randomness comes from the caller's ``random.Random``, so an inventory is a
function of its seed.
"""

from __future__ import annotations

import gzip
import json
import math
import re
from dataclasses import dataclass, field
from datetime import date, timedelta
from pathlib import Path

import yaml

# ---------------------------------------------------------------------------
# Versions and CPE names
# ---------------------------------------------------------------------------
_TOKEN = re.compile(r"\d+|[a-z]+")
_SPLIT = re.compile(r"(?<!\\):")
_RANGE_KEYS = ("versionStartIncluding", "versionStartExcluding",
               "versionEndIncluding", "versionEndExcluding")
CPE_FIELDS = ("part", "vendor", "product", "version", "update", "edition",
              "language", "sw_edition", "target_sw", "target_hw", "other")


def version_key(v: str) -> tuple:
    """Sort key for vendor version strings (numeric runs compare as numbers).

    "9.3" < "9.3p2" < "9.10"; "21.4R3" < "21.4R3-S4"; "10.0.19045.5131" sorts
    by build.
    """
    return tuple((0, int(t), "") if t.isdigit() else (1, 0, t) for t in _TOKEN.findall(str(v).lower()))


def branch_of(v: str, depth: int) -> str:
    """The release line of a version: its first ``depth`` numeric components."""
    if depth <= 0:
        return ""
    nums = re.findall(r"\d+", str(v))
    return ".".join(nums[:depth]) if len(nums) >= depth else ""


def parse_cpe(s: str) -> dict[str, str]:
    """CPE 2.3 formatted string -> field dict (escaped colons respected)."""
    parts = _SPLIT.split(s)
    if len(parts) < 13 or parts[0] != "cpe":
        return {}
    return dict(zip(CPE_FIELDS, parts[2:13]))


def format_cpe(fields: dict[str, str]) -> str:
    return "cpe:2.3:" + ":".join(fields.get(k, "*") or "*" for k in CPE_FIELDS)


def _in_range(vk: tuple, m: dict) -> bool:
    if "versionStartIncluding" in m and vk < version_key(m["versionStartIncluding"]):
        return False
    if "versionStartExcluding" in m and vk <= version_key(m["versionStartExcluding"]):
        return False
    if "versionEndIncluding" in m and vk > version_key(m["versionEndIncluding"]):
        return False
    if "versionEndExcluding" in m and vk >= version_key(m["versionEndExcluding"]):
        return False
    return True


_TARGET_SW_ALIASES = {
    "windows": {"windows", "microsoft_windows"},
    "linux": {"linux", "linux_kernel"},
    "macos": {"macos", "mac_os_x", "mac_os", "macos_x"},
    "iphone_os": {"iphone_os", "ios", "ipados"},
    "android": {"android"},
    "unix": {"unix", "aix", "solaris"},
    "appliance": set(),
}


def _field_ok(crit: str, have: str) -> bool:
    """A criteria field accepts an asset field: ANY/NA in either, or equal."""
    return crit in ("*", "-", "") or have in ("*", "") or crit == have


# ---------------------------------------------------------------------------
# Catalog
# ---------------------------------------------------------------------------
def weibull_params(half_life_days: float, remaining_at_365: float | None = None,
                   shape: float | None = None) -> tuple[float, float]:
    """Weibull (shape k, scale lam) with median ``half_life_days`` and, if given,
    survival ``remaining_at_365`` at one year; else the given shape."""
    if shape is None:
        if remaining_at_365 is None:
            raise ValueError("patch_lag needs remaining_at_365 or shape")
        shape = math.log(math.log(1.0 / remaining_at_365) / math.log(2.0)) / math.log(365.0 / half_life_days)
    lam = half_life_days / math.log(2.0) ** (1.0 / shape)
    return shape, lam


@dataclass
class OsEntry:
    key: str
    family: str
    classes: tuple[str, ...]
    cpe: dict[str, str]
    mode: str
    platform: str
    weight: float
    eol: date | None = None
    branch: str | None = None
    branch_depth: int = 0
    released: date | None = None

    @property
    def product_key(self) -> str:
        return f"{self.cpe['vendor']}:{self.cpe['product']}"


@dataclass
class Product:
    key: str
    cpe: dict[str, str]
    mode: str
    branch_depth: int = 0
    eol: date | None = None

    @property
    def product_key(self) -> str:
        return f"{self.cpe['vendor']}:{self.cpe['product']}"


def _cpe_fields(spec: dict) -> dict[str, str]:
    part, vendor, product = spec["cpe"].split(":", 2)
    f = {k: "*" for k in CPE_FIELDS}
    f.update(part=part, vendor=vendor, product=product)
    for k in ("version", "update", "sw_edition", "target_hw"):
        if k in spec:
            f[k] = str(spec[k])
    return f


def _date(v) -> date | None:
    if v is None or isinstance(v, date):
        return v
    return date.fromisoformat(str(v))


class Catalog:
    """configs/software_catalog.yaml, parsed."""

    def __init__(self, path: str | Path):
        raw = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
        self.path = str(path)
        self.lag = {k: weibull_params(**v) for k, v in raw["patch_lag"].items()}
        self.os: dict[str, OsEntry] = {}
        for key, s in raw["operating_systems"].items():
            classes = s["class"] if isinstance(s["class"], list) else [s["class"]]
            branch = str(s["branch"]) if "branch" in s else None
            depth = int(s.get("branch_depth", (branch.count(".") + 1) if branch else 0))
            self.os[key] = OsEntry(key, s["family"], tuple(classes), _cpe_fields(s), s["mode"],
                                   s["platform"], float(s["weight"]), _date(s.get("eol")),
                                   branch, depth, _date(s.get("released")))
        self.products = {
            key: Product(key, _cpe_fields(s), s["mode"], int(s.get("branch_depth", 0)),
                         _date(s.get("eol")))
            for key, s in raw["products"].items()
        }
        self.client_software = raw.get("client_software", {})
        self.server_baseline = raw.get("server_baseline", {})
        self.roles = raw["roles"]
        self.family_aliases = raw.get("family_aliases", {})
        self.zones = raw["zones"]

    def product_keys(self) -> set[str]:
        """vendor:product of every OS and application in the catalog."""
        return {e.product_key for e in self.os.values()} | {p.product_key for p in self.products.values()}


# ---------------------------------------------------------------------------
# NVD slice: the CVEs whose configurations name a catalog product
# ---------------------------------------------------------------------------
@dataclass
class CveRecord:
    id: str
    pub: date
    cvss: dict | None
    kev: str | None
    conf: list


class NvdSlice:
    """CVE records with configurations naming a catalog product, indexed by product."""

    def __init__(self, path: str | Path, catalog: Catalog):
        self.records: list[CveRecord] = []
        with gzip.open(path, "rt", encoding="utf-8") as fh:
            meta_line = fh.readline()
            self.meta = json.loads(meta_line).get("meta", {})
            for line in fh:
                r = json.loads(line)
                self.records.append(CveRecord(r["id"], date.fromisoformat(r["pub"]), r.get("cvss"),
                                              r.get("kev"), r["conf"]))
        self.by_id = {r.id: i for i, r in enumerate(self.records)}
        # product -> [(record index, configuration index)]
        self.index: dict[str, list[tuple[int, int]]] = {}
        # product -> fixed versions with the date NVD first shows each fix
        fixes: dict[str, dict[str, date]] = {}
        # product -> versions named in exact criteria, with first date seen
        listed: dict[str, dict[str, date]] = {}
        for ri, r in enumerate(self.records):
            for ci, cfg in enumerate(r.conf):
                keys = set()
                for node in cfg.get("nodes", []):
                    for m in node.get("cpeMatch", []):
                        if not m.get("vulnerable"):
                            continue
                        f = parse_cpe(m["criteria"])
                        if not f:
                            continue
                        k = f"{f['vendor']}:{f['product']}"
                        keys.add(k)
                        if "versionEndExcluding" in m:
                            v = m["versionEndExcluding"]
                            d = fixes.setdefault(k, {})
                            if v not in d or r.pub < d[v]:
                                d[v] = r.pub
                        elif not any(x in m for x in _RANGE_KEYS) and f["version"] not in ("*", "-", ""):
                            d = listed.setdefault(k, {})
                            v = f["version"]
                            if v not in d or r.pub < d[v]:
                                d[v] = r.pub
                for k in keys:
                    self.index.setdefault(k, []).append((ri, ci))
        self.fixes = {k: sorted(((d, v) for v, d in vs.items()), key=lambda t: (t[0], version_key(t[1])))
                      for k, vs in fixes.items()}
        self.listed = {k: sorted(((d, v) for v, d in vs.items()), key=lambda t: (t[0], version_key(t[1])))
                       for k, vs in listed.items()}

    # -- release lines and installed versions --------------------------------
    def branches(self, key: str, depth: int, start: date, end: date) -> list[str]:
        """Release lines NVD shows fixed or affected between ``start`` and ``end``."""
        out = set()
        for d, v in self.fixes.get(key, []) + self.listed.get(key, []):
            if start <= d <= end:
                b = branch_of(v, depth)
                if b:
                    out.add(b)
        return sorted(out, key=version_key)

    def latest_branch(self, key: str, depth: int, end: date) -> str:
        bs = [branch_of(v, depth) for d, v in self.fixes.get(key, []) + self.listed.get(key, []) if d <= end]
        bs = [b for b in bs if b]
        return max(bs, key=version_key) if bs else ""

    def fixed_version(self, key: str, branch: str, depth: int, through: date) -> str | None:
        """Newest version in ``branch`` NVD shows as a fix by ``through``."""
        best = None
        for d, v in self.fixes.get(key, []):
            if d > through:
                break
            if depth and branch_of(v, depth) != branch:
                continue
            if best is None or version_key(v) > version_key(best):
                best = v
        return best

    def n_fixes(self, key: str, branch: str, depth: int) -> int:
        return sum(1 for _, v in self.fixes.get(key, []) if not depth or branch_of(v, depth) == branch)


# ---------------------------------------------------------------------------
# Installed items and matching
# ---------------------------------------------------------------------------
@dataclass
class Installed:
    """One installed OS or application, as the matcher sees it.

    ``basis`` says what the installed version encodes:
      "version"  a real version, the newest fix NVD shows by the patch date: a
                 version range decides; an open-ended range, a wildcard or
                 another version in the line falls back to the patch date;
      "line"     a release line only (NVD shows too few fixes to place a
                 version): ranges decide the line, the patch date the rest;
      "edition"  an edition NVD names without versions: the edition must
                 match and the CVE must postdate the patch.
    """

    key: str                 # vendor:product
    fields: dict[str, str]   # CPE fields of the installed instance
    basis: str
    branch: str
    depth: int
    patched: date            # last patch date for this item
    is_os: bool = False

    @property
    def version(self) -> str:
        return self.fields["version"]

    def to_record(self, name: str) -> dict:
        return {"name": name, "version": self.version, "cpe": format_cpe(self.fields),
                "version_basis": self.basis, "patched_through": self.patched.isoformat()}


@dataclass
class AssetProfile:
    """What the matcher needs about one asset."""

    items: list[Installed]
    platform: str            # windows, linux, macos, unix, appliance, iphone_os, android
    vendors: set[str] = field(default_factory=set)

    def by_key(self) -> dict[str, list[Installed]]:
        out: dict[str, list[Installed]] = {}
        for it in self.items:
            out.setdefault(it.key, []).append(it)
        return out


def _range_overlaps_line(m: dict, branch: str, depth: int) -> bool:
    """Whether a criteria version range reaches into release line ``branch``."""
    if not depth or not branch:
        return True
    lo = m.get("versionStartIncluding") or m.get("versionStartExcluding")
    hi = m.get("versionEndExcluding") or m.get("versionEndIncluding")
    bk = version_key(branch)
    lo_b = branch_of(lo, depth) if lo else None
    hi_b = branch_of(hi, depth) if hi else None
    if lo_b == branch or hi_b == branch:
        return True
    lo_ok = lo is None or (lo_b and version_key(lo_b) <= bk)
    hi_ok = hi is None or (hi_b and version_key(hi_b) > bk)
    return bool(lo_ok and hi_ok)


def _vulnerable_entry_matches(m: dict, f: dict, it: Installed, pub: date) -> bool:
    for k in ("update", "edition", "sw_edition", "target_hw", "other"):
        if not _field_ok(f[k], it.fields.get(k, "*")):
            return False
    tsw = f["target_sw"]
    if tsw not in ("*", "-", ""):
        have = it.fields.get("target_sw", "*")
        if have not in ("*", "") and tsw not in _TARGET_SW_ALIASES.get(have, {have}):
            return False
    ranged = any(k in m for k in _RANGE_KEYS)
    after_patch = pub > it.patched
    cv = f["version"]
    if it.basis == "edition":
        if cv not in ("*", "") and not ranged and cv != it.version:
            return False
        return after_patch
    if it.basis == "line":
        if ranged:
            return _range_overlaps_line(m, it.branch, it.depth) and after_patch
        if cv in ("*", "-", ""):
            return after_patch
        if it.depth and branch_of(cv, it.depth) != it.branch:
            return False
        return after_patch
    # basis == "version"
    if ranged:
        if not _in_range(version_key(it.version), m):
            return False
        has_end = "versionEndExcluding" in m or "versionEndIncluding" in m
        return True if has_end else after_patch
    if cv in ("*", "-", ""):
        return after_patch
    if cv == it.version:
        return True
    if it.depth and branch_of(cv, it.depth) != it.branch:
        return False
    return after_patch


def _platform_entry_matches(f: dict, prof: AssetProfile, keys: dict[str, list[Installed]]) -> bool:
    vendor, product, part = f["vendor"], f["product"], f["part"]
    if part == "h":
        return vendor in prof.vendors
    k = f"{vendor}:{product}"
    if k in keys:
        cv = f["version"]
        return any(cv in ("*", "-", "") or cv == it.version or
                   (it.depth and branch_of(cv, it.depth) == it.branch) for it in keys[k])
    if vendor == "microsoft" and product == "windows":
        return prof.platform == "windows"
    if (vendor, product) in (("apple", "macos"), ("apple", "mac_os_x"), ("apple", "mac_os")):
        return prof.platform == "macos"
    if (vendor, product) == ("linux", "linux_kernel"):
        return prof.platform == "linux"
    if (vendor, product) in (("apple", "iphone_os"), ("apple", "ipados")):
        return prof.platform == "iphone_os"
    if (vendor, product) == ("google", "android"):
        return prof.platform == "android"
    return False


def _node_eval(node: dict, prof: AssetProfile, keys, pub: date, hit: list) -> bool:
    results = []
    for m in node.get("cpeMatch", []):
        f = parse_cpe(m["criteria"])
        if not f:
            results.append(False)
            continue
        if m.get("vulnerable"):
            k = f"{f['vendor']}:{f['product']}"
            ok = False
            for it in keys.get(k, ()):
                if _vulnerable_entry_matches(m, f, it, pub):
                    ok = True
                    hit.append(it)
                    break
            results.append(ok)
        else:
            results.append(_platform_entry_matches(f, prof, keys))
    if not results:
        out = True
    elif node.get("operator", "OR") == "AND":
        out = all(results)
    else:
        out = any(results)
    return (not out) if node.get("negate") else out


def config_matches(cfg: dict, prof: AssetProfile, keys, pub: date) -> Installed | None:
    """The installed item a CVE configuration hits on this asset, or None."""
    hit: list[Installed] = []
    vals = [_node_eval(n, prof, keys, pub, hit) for n in cfg.get("nodes", [])]
    if not vals:
        return None
    ok = all(vals) if cfg.get("operator", "OR") == "AND" else any(vals)
    return hit[0] if ok and hit else None


def match_asset(prof: AssetProfile, nvd: NvdSlice, snapshot: date) -> dict[str, Installed]:
    """CVE id -> the installed item it applies through, for every CVE published
    before ``snapshot`` whose NVD configuration the asset satisfies."""
    keys = prof.by_key()
    seen: set[tuple[int, int]] = set()
    out: dict[str, Installed] = {}
    for k in keys:
        for ri, ci in nvd.index.get(k, ()):
            if (ri, ci) in seen:
                continue
            seen.add((ri, ci))
            r = nvd.records[ri]
            if r.pub >= snapshot or r.id in out:
                continue
            it = config_matches(r.conf[ci], prof, keys, r.pub)
            if it is not None:
                out[r.id] = it
    return out


# ---------------------------------------------------------------------------
# Building an asset's software
# ---------------------------------------------------------------------------
class InventoryModel:
    """Draws OS, software, patch level and findings for assets."""

    def __init__(self, catalog: Catalog, nvd: NvdSlice, snapshot: date):
        self.catalog = catalog
        self.nvd = nvd
        self.snapshot = snapshot

    # -- OS ------------------------------------------------------------------
    def allowed_families(self, asset_type: str) -> list[str]:
        role = self.catalog.roles.get(asset_type)
        return list(role["families"]) if role else ["Windows", "Linux"]

    def choose_family(self, asset_type: str, scenario_weights: dict[str, float], rng) -> str:
        allowed = self.allowed_families(asset_type)
        alias = self.catalog.family_aliases
        weights: dict[str, float] = {}
        for fam, w in (scenario_weights or {}).items():
            fam = alias.get(fam, fam)
            if fam in allowed and w > 0:
                weights[fam] = weights.get(fam, 0.0) + float(w)
        if not weights:
            weights = {fam: 1.0 for fam in allowed}
        fams = sorted(weights)
        return rng.choices(fams, weights=[weights[f] for f in fams], k=1)[0]

    def choose_os(self, asset_type: str, family: str, rng) -> OsEntry:
        role = self.catalog.roles.get(asset_type, {})
        if family == "Network":
            keys = list(role.get("appliances") or [])
            cands = [self.catalog.os[k] for k in keys]
        else:
            cls = {"Virtualization": "hypervisor", "Mobile": "mobile", "Legacy": "mainframe"}.get(
                family, role.get("class", "server"))
            cands = [e for e in self.catalog.os.values() if e.family == family and cls in e.classes]
        if not cands:
            raise ValueError(f"no catalog OS for {asset_type} / {family}")
        return rng.choices(cands, weights=[e.weight for e in cands], k=1)[0]

    # -- software ------------------------------------------------------------
    def _draw_items(self, items: list[dict], rng) -> list[str]:
        out = []
        for spec in items:
            if rng.random() >= float(spec.get("p", 1.0)):
                continue
            if "one_of" in spec:
                choices = sorted(spec["one_of"])
                out.append(rng.choices(choices, weights=[float(spec["one_of"][c]) for c in choices], k=1)[0])
            else:
                out.append(spec["product"])
        return out

    def choose_software(self, asset_type: str, os_entry: OsEntry, rng) -> list[str]:
        role = self.catalog.roles.get(asset_type, {})
        fam = os_entry.family
        prods: list[str] = []
        if "client" in os_entry.classes and role.get("class") == "client":
            prods += self._draw_items(self.catalog.client_software.get(fam, []), rng)
        elif fam in self.catalog.server_baseline and role.get("class") in ("server", None):
            prods += self._draw_items(self.catalog.server_baseline[fam], rng)
        prods += self._draw_items((role.get("software") or {}).get(fam, []), rng)
        seen, out = set(), []
        for p in prods:
            if p not in seen:
                seen.add(p)
                out.append(p)
        return out

    # -- patch level and versions -------------------------------------------
    def lag_class(self, os_entry: OsEntry) -> str:
        return {"windows": "windows", "macos": "macos", "linux": "linux_unix", "unix": "linux_unix",
                "appliance": "appliance", "iphone_os": "mobile", "android": "mobile"}[os_entry.platform]

    def draw_patch_date(self, os_entry: OsEntry, rng) -> date:
        """Snapshot minus a lag drawn from the platform's remediation curve, never
        before the OS release: a lag longer than the release's age means the asset
        has not been patched since release, with software of that time."""
        k, lam = self.catalog.lag[self.lag_class(os_entry)]
        u = 1.0 - rng.random()  # (0, 1]
        lag_days = lam * (-math.log(u)) ** (1.0 / k)
        lag_days = min(lag_days, 365.25 * 30)
        patched = self.snapshot - timedelta(days=int(round(lag_days)))
        if os_entry.released is not None and patched < os_entry.released:
            patched = os_entry.released
        return patched

    def _installed(self, key: str, fields: dict, mode: str, depth: int, fixed_branch: str | None,
                   eol: date | None, patched: date, rng, is_os: bool, platform: str) -> Installed:
        through = min(patched, eol) if eol else patched
        f = dict(fields)
        if not is_os and f.get("target_sw", "*") == "*" and platform in _TARGET_SW_ALIASES:
            f["target_sw"] = platform
        if mode == "edition":
            return Installed(key, f, "edition", "", 0, through, is_os)
        branch = fixed_branch or ""
        if not branch and depth:
            cands = self.nvd.branches(key, depth, through - timedelta(days=730), through)
            branch = rng.choice(cands) if cands else self.nvd.latest_branch(key, depth, through)
        v = self.nvd.fixed_version(key, branch, depth, through)
        if v is None or self.nvd.n_fixes(key, branch, depth) < 3:
            f["version"] = branch or "*"
            return Installed(key, f, "line", branch, depth, through, is_os)
        f["version"] = v
        return Installed(key, f, "version", branch, depth, through, is_os)

    def build_profile(self, os_entry: OsEntry, product_keys: list[str], patched: date, rng):
        """The asset's installed items (OS first) and the asset fields recording them."""
        os_item = self._installed(os_entry.product_key, os_entry.cpe, os_entry.mode, os_entry.branch_depth,
                                  os_entry.branch, os_entry.eol, patched, rng, True, os_entry.platform)
        items = [os_item]
        records = []
        for pk in product_keys:
            p = self.catalog.products[pk]
            it = self._installed(p.product_key, p.cpe, p.mode, p.branch_depth, None, p.eol, patched,
                                 rng, False, os_entry.platform)
            items.append(it)
            records.append(it.to_record(_display(p.cpe)))
        prof = AssetProfile(items, os_entry.platform, {it.fields["vendor"] for it in items})
        os_fields = {
            "os_catalog_id": os_entry.key,
            "os_cpe": format_cpe(os_item.fields),
            "os_version_basis": os_item.basis,
            "os_patched_through": os_item.patched.isoformat(),
        }
        return prof, records, os_fields

    # -- findings ------------------------------------------------------------
    def profile_from_asset(self, asset: dict) -> AssetProfile:
        """Rebuild the matcher's view of an asset from its generated record."""
        cat = self.catalog
        os_entry = cat.os[asset["os_catalog_id"]]
        os_f = parse_cpe(asset["os_cpe"])
        items = [_item(os_entry.product_key, os_f, asset["os_version_basis"], os_entry.branch_depth,
                       asset["os_patched_through"], True)]
        by_key = {p.product_key: p for p in cat.products.values()}
        for sw in asset.get("installed_software", []):
            f = parse_cpe(sw["cpe"])
            k = f"{f['vendor']}:{f['product']}"
            items.append(_item(k, f, sw["version_basis"], by_key[k].branch_depth, sw["patched_through"], False))
        return AssetProfile(items, os_entry.platform, {it.fields["vendor"] for it in items})


def _item(key: str, f: dict, basis: str, depth: int, patched: str, is_os: bool) -> Installed:
    branch = branch_of(f["version"], depth) if (depth and basis != "edition") else ""
    return Installed(key, f, basis, branch, depth, date.fromisoformat(patched), is_os)


def _display(cpe: dict) -> str:
    vendor = cpe["vendor"].replace("_", " ").title()
    product = cpe["product"].replace("_", " ").title()
    return product if product.lower().startswith(vendor.lower()) else f"{vendor} {product}"


def load_model(catalog_path: str | Path, slice_path: str | Path, snapshot: date) -> InventoryModel:
    cat = Catalog(catalog_path)
    return InventoryModel(cat, NvdSlice(slice_path, cat), snapshot)


__all__ = [
    "Catalog", "NvdSlice", "InventoryModel", "AssetProfile", "Installed", "load_model",
    "match_asset", "parse_cpe", "format_cpe", "version_key", "branch_of", "weibull_params",
]
