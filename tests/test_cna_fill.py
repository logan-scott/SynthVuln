"""CVE List affected entries as NVD-style configurations (src/cna_fill.py)."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from src.cna_fill import configurations, load_rules, version_bounds  # noqa: E402

RULES = load_rules([
    {"vendor": "mozilla", "product": "firefox", "cpe": "a:mozilla:firefox"},
    {"vendor": "red hat", "product": "red hat enterprise linux 9", "cpe": "o:redhat:enterprise_linux",
     "edition": {"version": "9.0"}},
    {"vendor": "google", "product": "android", "cpe": "o:google:android", "edition": {"version": "from_major"}},
])


def record(*affected):
    return {"containers": {"cna": {"affected": list(affected)}}}


def test_ranges_and_single_versions():
    assert version_bounds([{"version": "0", "lessThan": "23.2R2-S7.7", "status": "affected"},
                           {"version": "23.4", "lessThan": "23.4R2-S8.13", "status": "affected"}],
                          "unaffected") == [{"versionEndExcluding": "23.2R2-S7.7"},
                                            {"versionStartIncluding": "23.4", "versionEndExcluding": "23.4R2-S8.13"}]
    assert version_bounds([{"version": "7.6.1", "lessThanOrEqual": "7.6.6", "status": "affected"}], "unaffected") == \
        [{"versionStartIncluding": "7.6.1", "versionEndIncluding": "7.6.6"}]
    assert version_bounds([{"version": "9.16.4.42", "status": "affected"}], "unknown") == [{"version": "9.16.4.42"}]


def test_free_text_forms():
    assert version_bounds([{"version": "7.3.3-7015 and older versions", "status": "affected"}], "unknown") == \
        [{"versionEndIncluding": "7.3.3-7015"}]
    assert version_bounds([{"version": "8.4.0-8.4.13", "status": "affected"}], "unknown") == \
        [{"versionStartIncluding": "8.4.0", "versionEndIncluding": "8.4.13"}]
    # a build number, not a span across major versions
    assert version_bounds([{"version": "13.1-37.38", "status": "affected"}], "unknown") == [{"version": "13.1-37.38"}]
    # special builds are left out
    assert version_bounds([{"version": "0", "lessThan": "14.1-73.58 FIPS", "status": "affected"}], "unaffected") == []


def test_fixed_version_only():
    assert version_bounds([{"version": "153.0.3", "status": "unaffected"}], "unknown") == \
        [{"versionEndExcluding": "153.0.3"}]
    assert version_bounds([{"version": "153.0.3", "status": "unaffected"}], "unaffected") == []
    # package versions cannot bound a product version
    assert version_bounds([{"version": "2:3.0.4-4.el9", "status": "unaffected", "versionType": "rpm"}], "affected") == []


def test_configurations_map_products_and_editions():
    conf = configurations(record(
        {"vendor": "Mozilla", "product": "Firefox", "versions": [{"version": "unspecified", "lessThan": "146", "status": "affected"}]},
        {"vendor": "Red Hat", "product": "Red Hat Enterprise Linux 9", "defaultStatus": "affected",
         "versions": [{"version": "2:3.0.4-4.el9", "lessThan": "*", "status": "unaffected", "versionType": "rpm"}]},
        {"vendor": "Example", "product": "Other", "versions": [{"version": "1.0", "status": "affected"}]},
    ), RULES)
    matches = conf[0]["nodes"][0]["cpeMatch"]
    assert matches == [
        {"vulnerable": True, "criteria": "cpe:2.3:a:mozilla:firefox:*:*:*:*:*:*:*:*", "versionEndExcluding": "146"},
        {"vulnerable": True, "criteria": "cpe:2.3:o:redhat:enterprise_linux:9.0:*:*:*:*:*:*:*"},
    ]


def test_kernel_entries_and_unaffected_editions_are_skipped():
    assert configurations(record(
        {"vendor": "Red Hat", "product": "Red Hat Enterprise Linux 9", "packageName": "kernel", "defaultStatus": "affected"},
        {"vendor": "Google", "product": "Android", "versions": [{"version": "Android kernel", "status": "affected"}]},
        {"vendor": "Red Hat", "product": "Red Hat Enterprise Linux 9", "defaultStatus": "unaffected"},
    ), RULES) == []
    conf = configurations(record({"vendor": "Google", "product": "Android", "defaultStatus": "unaffected",
                                  "versions": [{"version": "15", "status": "affected"}, {"version": "16", "status": "affected"}]}), RULES)
    assert [m["criteria"].split(":")[5] for m in conf[0]["nodes"][0]["cpeMatch"]] == ["15.0", "16.0"]


def test_only_fixed_versions_leave_the_rest_affected():
    """Mozilla's form: each line's fix is unaffected up to the end of its line."""
    assert version_bounds([{"status": "unaffected", "version": "153.5", "lessThanOrEqual": "153.*", "versionType": "rpm"},
                           {"status": "unaffected", "version": "158", "lessThanOrEqual": "*", "versionType": "rpm"}],
                          "unknown") == [{"versionEndExcluding": "153.5"},
                                         {"versionStartIncluding": "154", "versionEndExcluding": "158"}]
