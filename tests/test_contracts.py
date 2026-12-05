"""Contract tests for the external sources Scylax parses.

Each source has a recorded response in tests/contracts/fixtures/ and a
``check_*`` function that asserts the fields Scylax reads are still there with
the expected types. The offline tests run the checks and the parsers on the
fixtures, so a parser change that breaks the format fails here.

With SCYLAX_LIVE_CONTRACTS=1 the same checks run against the real APIs (see
.github/workflows/contracts.yml): an upstream format change then fails a test
instead of silently producing empty results. An unreachable or throttled API
skips its test; only a 200 answer with the wrong shape fails.
"""
import json
import os
import re
import sys
import time
import unittest
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from recon import nvd  # noqa: E402
from recon.phases import osint  # noqa: E402
from recon.runner import http_get_json  # noqa: E402

FIXTURES = Path(__file__).resolve().parent / "contracts" / "fixtures"
LIVE = os.environ.get("SCYLAX_LIVE_CONTRACTS") == "1"
CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$")
UA = {"User-Agent": "Scylax/1.0"}


def load(name: str) -> Any:
    return json.loads((FIXTURES / name).read_text(encoding="utf-8"))


def _need(cond: bool, msg: str) -> None:
    if not cond:
        raise AssertionError(msg)


# --- Shape checks: the fields each parser reads ------------------------------


def check_crtsh(data: Any) -> None:
    _need(isinstance(data, list) and data, "crt.sh: expected a non-empty JSON list")
    for item in data:
        _need(isinstance(item, dict), "crt.sh: entries must be objects")
        _need(isinstance(item.get("name_value"), str), "crt.sh: 'name_value' missing or not a string")
        _need(isinstance(item.get("not_before"), str), "crt.sh: 'not_before' missing or not a string")


def check_certspotter(data: Any) -> None:
    _need(isinstance(data, list) and data, "certspotter: expected a non-empty JSON list")
    for item in data:
        _need(isinstance(item.get("dns_names"), list), "certspotter: 'dns_names' missing or not a list")
        _need(isinstance(item.get("not_before"), str), "certspotter: 'not_before' missing")
        _need(bool(item.get("id")), "certspotter: 'id' (pagination cursor) missing")


def _check_hibp_breach(b: Any, where: str) -> None:
    _need(isinstance(b, dict), f"{where}: breach must be an object")
    for key, typ in (("Name", str), ("Title", str), ("BreachDate", str), ("PwnCount", int),
                     ("DataClasses", list), ("IsVerified", bool), ("IsSensitive", bool)):
        _need(isinstance(b.get(key), typ), f"{where}: '{key}' missing or not {typ.__name__}")


def check_hibp_breach(data: Any) -> None:
    _check_hibp_breach(data, "HIBP /breach/{name}")


def check_hibp_breaches(data: Any) -> None:
    _need(isinstance(data, list) and data, "HIBP /breaches: expected a non-empty JSON list")
    for b in data:
        _check_hibp_breach(b, "HIBP /breaches")


def check_xposedornot(data: Any) -> None:
    _need(isinstance(data, dict), "XposedOrNot: expected a JSON object")
    raw = data.get("breaches")
    _need(isinstance(raw, list) and raw, "XposedOrNot: 'breaches' missing or empty")
    _need(all(isinstance(x, (list, str)) for x in raw), "XposedOrNot: 'breaches' items must be lists or strings")


def check_shodan_host(data: Any) -> None:
    _need(isinstance(data, dict), "Shodan host: expected a JSON object")
    _need(isinstance(data.get("ip_str"), str), "Shodan host: 'ip_str' missing")
    _need(isinstance(data.get("ports"), list), "Shodan host: 'ports' missing or not a list")
    _need(all(isinstance(p, int) for p in data["ports"]), "Shodan host: 'ports' must be integers")
    _need(isinstance(data.get("hostnames"), list), "Shodan host: 'hostnames' missing")
    _need(isinstance(data.get("last_update"), str), "Shodan host: 'last_update' missing")
    vulns = data.get("vulns", [])  # absent when Shodan knows no CVE for the IP
    _need(isinstance(vulns, (list, dict)), "Shodan host: 'vulns' must be a list or an object")
    _need(all(CVE_RE.match(str(v)) for v in vulns), "Shodan host: 'vulns' must hold CVE IDs")


def _check_cvedb_cve(item: Any, where: str) -> None:
    _need(isinstance(item, dict), f"{where}: CVE must be an object")
    _need(CVE_RE.match(str(item.get("cve_id", ""))) is not None, f"{where}: 'cve_id' missing")
    _need("cvss" in item or "cvss_v3" in item, f"{where}: no 'cvss' / 'cvss_v3'")
    _need(isinstance(item.get("kev"), bool), f"{where}: 'kev' missing or not a boolean")
    _need(isinstance(item.get("summary"), str), f"{where}: 'summary' missing")


def check_cvedb_cve(data: Any) -> None:
    _check_cvedb_cve(data, "CVEDB /cve/{id}")


def check_cvedb_cpe(data: Any) -> None:
    _need(isinstance(data, dict) and isinstance(data.get("cves"), list), "CVEDB /cves: 'cves' list missing")
    _need(bool(data["cves"]), "CVEDB /cves: no CVE for a CPE that has many")
    for item in data["cves"]:
        _check_cvedb_cve(item, "CVEDB /cves")


def check_nvd(data: Any) -> None:
    _need(isinstance(data, dict), "NVD: expected a JSON object")
    vulns = data.get("vulnerabilities")
    _need(isinstance(vulns, list) and vulns, "NVD: 'vulnerabilities' missing or empty")
    for v in vulns:
        cve = v.get("cve")
        _need(isinstance(cve, dict), "NVD: 'cve' object missing")
        _need(CVE_RE.match(str(cve.get("id", ""))) is not None, "NVD: 'cve.id' missing")
        _need(isinstance(cve.get("metrics"), dict), "NVD: 'cve.metrics' missing")
        _need(isinstance(cve.get("descriptions"), list), "NVD: 'cve.descriptions' missing")
    modern = [
        m for v in vulns for k, ms in v["cve"]["metrics"].items()
        if k.startswith("cvssMetricV") and k != "cvssMetricV2" for m in ms
    ]
    _need(bool(modern), "NVD: no CVSS v3/v4 metric in any CVE")
    for m in modern:
        _need(isinstance(m.get("cvssData", {}).get("baseScore"), (int, float)),
              "NVD: 'cvssData.baseScore' missing")


def check_kev(data: Any) -> None:
    _need(isinstance(data, dict), "KEV: expected a JSON object")
    vulns = data.get("vulnerabilities")
    _need(isinstance(vulns, list) and vulns, "KEV: 'vulnerabilities' missing or empty")
    _need(all(CVE_RE.match(str(v.get("cveID", ""))) for v in vulns), "KEV: 'cveID' missing")


# --- Offline: recorded fixtures ------------------------------------------------


class TestRecordedContracts(unittest.TestCase):
    def test_crtsh(self) -> None:
        data = load("crtsh_wildcard.json")
        check_crtsh(data)
        pairs = osint.parse_crtsh(data)
        names = {n for n, _ in pairs}
        self.assertIn("example.com", names)
        self.assertFalse(any(n.startswith("*.") for n in names), "wildcards keep their '*.'")
        # every name_value line becomes a pair
        self.assertEqual(len(pairs), sum(len(i["name_value"].splitlines()) for i in data))
        self.assertTrue(all(nb[:4].isdigit() for _, nb in pairs))

    def test_certspotter(self) -> None:
        data = load("certspotter_issuances.json")
        check_certspotter(data)
        pairs = osint.parse_certspotter(data)
        self.assertIn("example.com", {n for n, _ in pairs})
        self.assertFalse(any(n.startswith("*.") for n, _ in pairs))

    def test_hibp_breach_catalogue(self) -> None:
        data = load("hibp_breach.json")
        check_hibp_breach(data)
        row = osint.hibp_breach_row(data)
        self.assertEqual(row["name"], "Adobe")
        self.assertEqual(row["breach_date"], "2013-10-04")
        self.assertIn("Passwords", row["data_classes"].split(";"))
        self.assertEqual(row["is_verified"], "True")
        self.assertTrue(row["pwn_count"].isdigit() and int(row["pwn_count"]) > 0)

    def test_hibp_domain_breaches(self) -> None:
        data = load("hibp_breaches_domain.json")
        check_hibp_breaches(data)
        rows = [osint.hibp_breach_row(b) for b in data]
        self.assertEqual(rows[0]["name"], "Adobe")

    def test_xposedornot(self) -> None:
        data = load("xposedornot_check_email.json")
        check_xposedornot(data)
        self.assertEqual(osint.parse_xposedornot_names(data)[:2], ["Xsplit", "StarTribune"])

    def test_shodan_host(self) -> None:
        data = load("shodan_host.json")
        check_shodan_host(data)
        summary = osint.shodan_host_summary(data)
        self.assertEqual(summary["ip"], "203.0.113.10")
        self.assertEqual(summary["ports"], [22, 443])
        self.assertEqual(summary["vulns"], 2)

    def test_shodan_cvedb(self) -> None:
        cve = load("shodan_cvedb_cve.json")
        check_cvedb_cve(cve)
        info = osint.parse_cvedb_cve(cve)
        self.assertEqual(info["cvss"], "5.3")
        self.assertIn("user enumeration", info["summary"])
        cpe = load("shodan_cvedb_cpe.json")
        check_cvedb_cpe(cpe)
        rows = [osint.parse_cvedb_item(i) for i in cpe["cves"]]
        self.assertTrue(all(CVE_RE.match(r["cve_id"]) and r["cvss"] for r in rows))
        self.assertTrue(any(r["is_kev"] for r in rows))

    def test_nvd(self) -> None:
        data = load("nvd_cpe.json")
        check_nvd(data)
        items = nvd.parse_nvd_cves(data)
        ids = [i["cve_id"] for i in items]
        # the fixture holds one v2-only CVE, which is dropped
        self.assertEqual(ids, ["CVE-2017-15906", "CVE-2018-15473"])
        self.assertTrue(all(float(i["cvss"]) > 0 and i["summary"] for i in items))

    def test_kev(self) -> None:
        data = load("cisa_kev.json")
        check_kev(data)
        ids = nvd.parse_kev_ids(data)
        self.assertEqual(len(ids), len(data["vulnerabilities"]))

    def test_checks_catch_a_renamed_field(self) -> None:
        """A format change must fail the check, not pass with empty results."""
        crt = load("crtsh_wildcard.json")
        for item in crt:
            item["names"] = item.pop("name_value")
        self.assertEqual(osint.parse_crtsh(crt), [])  # what would happen silently
        with self.assertRaises(AssertionError):
            check_crtsh(crt)
        xon = {"breaches": {"Adobe": {}}}
        with self.assertRaises(AssertionError):
            check_xposedornot(xon)
        hibp = load("hibp_breach.json")
        hibp["DataClasses"] = "Email addresses"
        with self.assertRaises(AssertionError):
            check_hibp_breach(hibp)


# --- Live: the real APIs (SCYLAX_LIVE_CONTRACTS=1) -----------------------------


@unittest.skipUnless(LIVE, "set SCYLAX_LIVE_CONTRACTS=1 to query the real APIs")
class TestLiveContracts(unittest.TestCase):
    """Keyless public endpoints only, plus Shodan host when SHODAN_API_KEY is set.

    Queries use public test data: example.com, test@example.com and a
    well-known OpenSSH CPE.
    """

    def fetch(self, url: str, headers: dict[str, str] | None = None, tries: int = 3) -> Any:
        status = 0
        for attempt in range(tries):
            if attempt:
                time.sleep(10 * attempt)
            status, data = http_get_json(url, headers=headers, timeout=120)
            if status == 200:
                if data is None:
                    self.fail(f"{url}: HTTP 200 but the body is not JSON")
                return data
            if status not in (0, 429) and status < 500:
                break
        self.skipTest(f"{url}: HTTP {status} (unreachable or throttled, not a format change)")

    def test_crtsh(self) -> None:
        data = self.fetch("https://crt.sh/?q=%25.example.com&output=json")
        check_crtsh(data)
        self.assertTrue(osint.parse_crtsh(data))

    def test_certspotter(self) -> None:
        data = self.fetch(
            "https://api.certspotter.com/v1/issuances?domain=example.com"
            "&include_subdomains=true&expand=dns_names"
        )
        check_certspotter(data)
        self.assertTrue(osint.parse_certspotter(data))

    def test_hibp_catalogue(self) -> None:
        check_hibp_breach(self.fetch("https://haveibeenpwned.com/api/v3/breach/Adobe", UA))
        check_hibp_breaches(self.fetch("https://haveibeenpwned.com/api/v3/breaches?domain=adobe.com", UA))

    def test_xposedornot(self) -> None:
        data = self.fetch("https://api.xposedornot.com/v1/check-email/test%40example.com", UA)
        check_xposedornot(data)
        self.assertTrue(osint.parse_xposedornot_names(data))

    def test_shodan_cvedb(self) -> None:
        check_cvedb_cve(self.fetch("https://cvedb.shodan.io/cve/CVE-2018-15473"))
        check_cvedb_cpe(self.fetch("https://cvedb.shodan.io/cves?cpe23=cpe:2.3:a:openbsd:openssh:7.4"))

    def test_shodan_host(self) -> None:
        key = os.environ.get("SHODAN_API_KEY", "").strip()
        if not key:
            self.skipTest("SHODAN_API_KEY not set")
        data = self.fetch(f"https://api.shodan.io/shodan/host/8.8.8.8?key={key}")
        check_shodan_host(data)

    def test_nvd(self) -> None:
        key = os.environ.get("NVD_API_KEY", "").strip()
        data = self.fetch(
            f"{nvd.NVD_URL}?cpeName=cpe:2.3:a:openbsd:openssh:7.4:*:*:*:*:*:*:*",
            {"apiKey": key} if key else None,
        )
        check_nvd(data)
        self.assertTrue(nvd.parse_nvd_cves(data))

    def test_kev(self) -> None:
        data = self.fetch(nvd.KEV_URL)
        check_kev(data)
        self.assertTrue(nvd.parse_kev_ids(data))


if __name__ == "__main__":
    unittest.main()
