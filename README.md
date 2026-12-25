# 🇮🇷 Iran MikroTik IP List (Auto Updated)

This project generates an up-to-date list of Iranian IPv4 networks for MikroTik routers.

It is based on:

- RIPE NCC Country Resource List
- IPDeny Aggregated Country List
- DB-IP IP to Country Lite (attribution required, see below)
- RFC1918 private networks, CGNAT, loopback, and link-local ranges included in the same `IR` list
- Automatic weekly updates via GitHub Actions

---

## 🚀 One-Line MikroTik Install

Paste this into the MikroTik terminal:

```routeros
/tool fetch url="https://raw.githubusercontent.com/hgolshan/iran-mikrotik-iplist/main/install.rsc" dst-path=install.rsc check-certificate=yes-without-crl; /import install.rsc
```

Requirements:

- RouterOS 7 with a working certificate trust store. Recent RouterOS 7 builds include the public root store; on older builds import the required CA certificate first.
- An NTP-synchronized clock, otherwise certificate validation can fail.

The installer is safe to run again: it refreshes the address lists, the update script, and the scheduler.

---

## 📦 Features

- 🇮🇷 Iran public IPv4 ranges (RIPE + IPDeny + DB-IP)
- 🔄 Auto weekly updates (scheduler checks every 7 days)
- 🧠 Duplicate removal + CIDR aggregation
- 🏠 Local/private ranges included in `IR` with a distinct `Iran GeoIP local` comment
- 🔐 Certificate validation enabled for all downloads
- 📊 Per-source contribution and added/removed prefix reporting
- ⚡ MikroTik-ready `.rsc` format

---

## 📋 Address Lists

| List | Contents |
| --- | --- |
| `IR` | Public Iranian IPv4 prefixes (`Iran GeoIP`) plus `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `100.64.0.0/10`, `127.0.0.0/8`, `169.254.0.0/16` (`Iran GeoIP local`) |

Everything is kept in the single `IR` list, so existing firewall rules that reference `IR` need no changes. The `LOCAL` list is not used or modified, so an existing user-defined `LOCAL` list is safe.

Older versions created a separate `IR-LOCAL` list. Importing the current `iran_ipv4.rsc` moves those ranges into `IR` and removes `IR-LOCAL` automatically.

---

## 📡 Data Sources & Attribution

- [RIPE NCC Country Resource List](https://stat.ripe.net/docs/data-api/api-endpoints/country-resource-list)
- [IPDeny Aggregated Country List](https://www.ipdeny.com/ipblocks/)
- [DB-IP IP to Country Lite](https://db-ip.com/db/download/ip-to-country-lite)

DB-IP data attribution: **IP Geolocation by DB-IP** ([https://db-ip.com](https://db-ip.com)), licensed under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/).

The generator downloads the current month's DB-IP Lite CSV, falling back to the previous month if the current file is not yet published. All three sources are required; if any source fails, generation aborts and the existing `iran_ipv4.rsc` is kept.

---

## 📂 Files

- `generate.py` → builds the IP list
- `iran_ipv4.rsc` → generated MikroTik file
- `install.rsc` → one-line installer and scheduled updater
- `.github/workflows/update.yml` → automatic weekly generation
- `.github/workflows/routeros-integration.yml` → disposable CHR integration test
- `requirements.txt` → runtime dependency (`requests`)
- `requirements-test.txt` → integration-test dependency (`cryptography`)
- `tests/test_generate.py` → unit tests for the generator and repo contracts
- `tests/routeros_integration.py` → real RouterOS CHR import/update test

---

## ⚙️ How it works

1. GitHub Action runs every Friday at 00:00 UTC (GitHub may start it a little later).
2. RIPE, IPDeny, and DB-IP are fetched. If any source fails, or the prefix count drops too much, generation aborts and the existing file is kept.
3. The generator prints a source-contribution summary and added/removed prefixes compared with the previous file. On GitHub Actions this summary is also written to the job step summary.
4. `iran_ipv4.rsc` is written atomically. If only the timestamp would change, the existing file and timestamp are kept, so the workflow does not create empty weekly commits.
5. The workflow commits and pushes the updated file when it changes.
6. On the router, the `Update-IR-IP` scheduler runs the `iran-iplist-update` script every 7 days from its start date and imports the latest single `IR` list.

### Manual update on the router

```routeros
/system script run iran-iplist-update
```

### Check update results

```routeros
/log print where topics~"script"
/system scheduler print detail where name="Update-IR-IP"
```

### Uninstall

```routeros
/system scheduler remove [find where name="Update-IR-IP"]
/system script remove [find where name="iran-iplist-update"]
/ip firewall address-list remove [find list="IR"]
/file remove iran_ipv4.rsc
```

If an older installation still has a separate `IR-LOCAL` list, the current list import removes it automatically.

---

## 🧪 Testing

Unit tests need only the runtime dependency:

```bash
python -m pip install -r requirements.txt
python -m unittest discover -s tests -v
```

The integration test boots a disposable MikroTik CHR VM, imports `install.rsc` over HTTPS using a temporary test CA, runs the installed update script, and verifies the single `IR` list (including local ranges and their comments), removal of the legacy `IR-LOCAL` list, the scheduler/script, and that a user-defined `LOCAL` entry is preserved. It requires Docker and the test dependency:

```bash
python -m pip install -r requirements-test.txt
python generate.py
python tests/routeros_integration.py
```

The integration workflow runs this test on pull requests and can also be dispatched manually from GitHub Actions.

---

## 📡 Use case

- Policy routing (Iran vs Tunnel)
- ISP routing optimization
- MikroTik firewall address-list automation

> Note: the list contains IPv4 only. RIR registration data can include reserved or not-currently-announced prefixes, so validate routing behavior for your network.

---

## 👤 Author

Hossein
