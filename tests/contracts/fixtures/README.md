# Contract fixtures

Recorded responses of the external sources Scylax parses, used by
`tests/test_contracts.py`. Recorded on 2026-12-05 and trimmed to a few entries
(long lists such as `references` and `cpes` cut down); the structure of each
entry is unchanged.

| File | Request |
|---|---|
| `crtsh_wildcard.json` | `https://crt.sh/?q=%25.example.com&output=json` |
| `certspotter_issuances.json` | `https://api.certspotter.com/v1/issuances?domain=example.com&include_subdomains=true&expand=dns_names` |
| `hibp_breach.json` | `https://haveibeenpwned.com/api/v3/breach/Adobe` |
| `hibp_breaches_domain.json` | `https://haveibeenpwned.com/api/v3/breaches?domain=adobe.com` |
| `xposedornot_check_email.json` | `https://api.xposedornot.com/v1/check-email/test@example.com` |
| `shodan_cvedb_cve.json` | `https://cvedb.shodan.io/cve/CVE-2018-15473` |
| `shodan_cvedb_cpe.json` | `https://cvedb.shodan.io/cves?cpe23=cpe:2.3:a:openbsd:openssh:7.4` |
| `nvd_cpe.json` | `https://services.nvd.nist.gov/rest/json/cves/2.0?cpeName=cpe:2.3:a:openbsd:openssh:7.4:*:*:*:*:*:*:*` (one v2-only CVE and two v3.1 CVEs kept; `configurations` and `references` removed) |
| `cisa_kev.json` | `https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json` |
| `shodan_host.json` | **Not recorded**: the Host API needs a paid key. Built from the documented `/shodan/host/{ip}` format, with a TEST-NET-3 address. Replace it with a real, trimmed answer when a key is available. |

Only public test data is queried: `example.com`, `test@example.com`, Adobe's
public breach and a well-known OpenSSH CPE.

To refresh a fixture, fetch the URL again, trim it the same way and run
`python -m unittest tests.test_contracts -v`. The weekly
`.github/workflows/contracts.yml` job runs the same checks against the real
APIs (`SCYLAX_LIVE_CONTRACTS=1`).
