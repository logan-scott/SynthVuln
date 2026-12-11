"""NVD-style configurations from the affected products in a CVE List record.

NVD has no configurations for many CVEs. For those, the CVE's assigner (its
CNA) usually lists the affected products and versions in the CVE List record
(CVE JSON 5, ``containers.cna.affected``). This module maps those products to
catalog products by the names in ``configs/software_catalog.yaml``
(``cna_products``) and writes their versions as the version bounds NVD uses
(``versionStartIncluding``, ``versionEndExcluding``, ...), so the matcher in
``inventory_model`` reads them like NVD's own configurations.

Version entries are read as the CVE JSON 5 schema defines them: an affected
entry with ``lessThan`` or ``lessThanOrEqual`` is a range from its ``version``
(no lower bound for "0", "unspecified" and the like); an affected entry
without either is one version. Two free-text forms CNAs use are read too:
"X and older versions" (up to X) and "A-B" for a range within one major
version. Where a record lists only unaffected versions (fixes), every other
product version is taken as affected. An edition product (a
release the catalog names without versions, such as an operating system
edition) is affected when any entry for it is affected; the asset's patch
date then decides, as it does for NVD's edition criteria.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from src.inventory_model import CPE_FIELDS, version_key

_NO_BOUND = {"0", "0.0", "0.0.0", "unspecified", "?", "*", "n/a", "", "-", "all", "all versions"}
_SPECIAL_BUILD = re.compile(r"\s|fips|ndcpp", re.I)
_OLDER = re.compile(r"^(\S+)\s+(?:and|or)\s+(?:older|earlier|prior|lower|below)\b", re.I)
_SPAN = re.compile(r"^(\d+(?:\.\d+)+)\s*-\s*(\d+(?:\.\d+)+)$")
_KERNEL_PKG = re.compile(r"^(kernel|linux)(-|$)", re.I)
_PLAIN = re.compile(r"^\d[\w.\-]*$")
_PACKAGE = re.compile(r"[:~+]|el\d|ubuntu|deb\d|\.fc\d|suse", re.I)
_LINE_END = re.compile(r"^(\d+)\.\*$")


@dataclass
class Rule:
    vendor: re.Pattern
    product: re.Pattern
    part: str
    cpe_vendor: str
    cpe_product: str
    edition: dict = field(default_factory=dict)
    wildcard: bool = False


def load_rules(raw: list[dict]) -> list[Rule]:
    rules = []
    for r in raw:
        part, vendor, product = r["cpe"].split(":", 2)
        rules.append(Rule(re.compile(r["vendor"]), re.compile(r["product"]), part, vendor, product,
                          dict(r.get("edition") or {}), bool(r.get("wildcard", False))))
    return rules


def _rule_for(rules: list[Rule], vendor: str, product: str) -> Rule | None:
    v, p = vendor.strip().lower(), product.strip().lower()
    for r in rules:
        if r.vendor.fullmatch(v) and r.product.fullmatch(p):
            return r
    return None


def _criteria(rule: Rule, **fields: str) -> str:
    f = {k: "*" for k in CPE_FIELDS}
    f.update(part=rule.part, vendor=rule.cpe_vendor, product=rule.cpe_product)
    f.update({k: v for k, v in fields.items() if v})
    return "cpe:2.3:" + ":".join(f[k] for k in CPE_FIELDS)


def version_bounds(versions: list[dict], default_status: str) -> list[dict]:
    """Version bounds (NVD's keys) of the affected versions; {} means any version.

    Returns one dict per affected range or version: range keys, or
    ``{"version": v}`` for one version.
    """
    out: list[dict] = []
    affected = [v for v in versions if v.get("status") == "affected"]
    for v in affected:
        ver = str(v.get("version", "")).strip()
        if "lessThan" in v or "lessThanOrEqual" in v:
            key = "versionEndExcluding" if "lessThan" in v else "versionEndIncluding"
            hi = str(v.get("lessThan", v.get("lessThanOrEqual", ""))).strip()
            if _SPECIAL_BUILD.search(hi) or _SPECIAL_BUILD.search(ver):
                continue
            d = {}
            if ver.lower() not in _NO_BOUND:
                d["versionStartIncluding"] = ver
            if hi not in ("*", ""):
                d[key] = hi
            out.append(d)
            continue
        m = _OLDER.match(ver)
        if m:
            out.append({"versionEndIncluding": m.group(1)})
            continue
        m = _SPAN.match(ver)
        if m and m.group(1).split(".")[0] == m.group(2).split(".")[0] \
                and version_key(m.group(1)) <= version_key(m.group(2)):
            out.append({"versionStartIncluding": m.group(1), "versionEndIncluding": m.group(2)})
            continue
        if _SPECIAL_BUILD.search(ver):
            continue
        out.append({} if ver.lower() in _NO_BOUND else {"version": ver})
    if not affected and default_status != "unaffected":
        out.extend(_complement([v for v in versions if v.get("status") == "unaffected"]))
    return out


def _plain(v: str) -> bool:
    """A product version, not a distribution package version (epoch, release tag)."""
    return bool(_PLAIN.match(v)) and not _PACKAGE.search(v)


def _complement(unaffected: list[dict]) -> list[dict]:
    """Affected ranges implied by unaffected ones: a record that lists only fixed
    versions (Mozilla marks each line's fix unaffected up to "N.*" or "*") leaves
    every other version affected. An unaffected version without a range is a fix:
    it and every later version are unaffected."""
    spans = []
    for v in unaffected:
        start = str(v.get("version", "")).strip()
        if not _plain(start):
            return []
        if "lessThan" in v:
            end, incl = str(v["lessThan"]).strip(), False
        elif "lessThanOrEqual" in v:
            end, incl = str(v["lessThanOrEqual"]).strip(), True
        else:
            end, incl = "*", True
        line = _LINE_END.match(end)
        if end == "*":
            end = None
        elif line:
            end, incl = str(int(line.group(1)) + 1), False
        elif not _plain(end):
            return []
        spans.append((start, end, incl))
    spans.sort(key=lambda t: version_key(t[0]))
    out, lo, lo_incl = [], None, True
    for start, end, incl in spans:
        if lo is None or version_key(lo) < version_key(start):
            d = {} if lo is None else {("versionStartIncluding" if lo_incl else "versionStartExcluding"): lo}
            d["versionEndExcluding"] = start
            out.append(d)
        if end is None:
            return out
        if lo is None or version_key(end) > version_key(lo):
            lo, lo_incl = end, not incl
    if spans:
        out.append({("versionStartIncluding" if lo_incl else "versionStartExcluding"): lo})
    return out


def _is_affected(entry: dict) -> bool:
    if entry.get("defaultStatus") == "affected":
        return True
    return any(v.get("status") == "affected" for v in entry.get("versions", []) or [])


def _edition_versions(rule: Rule, entry: dict) -> list[str]:
    spec = rule.edition.get("version", "*")
    if spec == "from_major":
        majors = {re.match(r"^\d+", str(v.get("version", ""))).group(0)
                  for v in entry.get("versions", []) or []
                  if v.get("status") == "affected" and re.match(r"^\d+$", str(v.get("version", "")).strip())}
        return sorted(f"{m}.0" for m in majors)
    if spec == "from_version":
        out = set()
        for v in entry.get("versions", []) or []:
            if v.get("status") != "affected":
                continue
            m = re.match(r"^(\d+\.\d+)", str(v.get("version", "")).strip())
            if m:
                out.add(m.group(1))
        return sorted(out)
    return [str(spec)]


def configurations(record: dict, rules: list[Rule]) -> list[dict]:
    """NVD-style configurations for the catalog products a CVE List record marks
    affected (empty when none maps)."""
    containers = record.get("containers", {}) or {}
    entries = list((containers.get("cna", {}) or {}).get("affected", []) or [])
    for adp in containers.get("adp", []) or []:
        entries += list(adp.get("affected", []) or [])
    matches: list[dict] = []
    seen: set[str] = set()
    for e in entries:
        rule = _rule_for(rules, e.get("vendor") or "", e.get("product") or "")
        if rule is None or _KERNEL_PKG.match(str(e.get("packageName", ""))):
            continue
        if any("kernel" in str(v.get("version", "")).lower() for v in e.get("versions", []) or []):
            continue
        if rule.edition:
            if not _is_affected(e):
                continue
            extra = {k: v for k, v in rule.edition.items() if k != "version"}
            for ver in _edition_versions(rule, e):
                m = {"vulnerable": True, "criteria": _criteria(rule, version=ver, **extra)}
                key = repr(sorted(m.items()))
                if key not in seen:
                    seen.add(key)
                    matches.append(m)
            continue
        if rule.wildcard:
            bounds = [{}] if _is_affected(e) else []
        else:
            bounds = version_bounds(e.get("versions", []) or [], str(e.get("defaultStatus", "unknown")))
        for b in bounds:
            ver = b.pop("version", "*")
            m = {"vulnerable": True, "criteria": _criteria(rule, version=ver), **b}
            key = repr(sorted(m.items()))
            if key not in seen:
                seen.add(key)
                matches.append(m)
    if not matches:
        return []
    return [{"nodes": [{"operator": "OR", "negate": False, "cpeMatch": matches}]}]
