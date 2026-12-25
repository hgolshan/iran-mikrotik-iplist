import gzip
import ipaddress
import math
import os
import re
import sys
import tempfile
from datetime import datetime, timedelta, timezone

import requests

COUNTRY = "IR"
LIST_NAME = COUNTRY
TEMP_LIST = f"{COUNTRY}-new"
OLD_LIST = f"{COUNTRY}-old"
OUTPUT = "iran_ipv4.rsc"
MIN_EXPECTED_PREFIXES = 1000
MAX_PREFIX_DROP_RATIO = 0.20
TIMEOUT = 60
DBIP_URL_TEMPLATE = (
    "https://download.db-ip.com/free/"
    "dbip-country-lite-{year:04d}-{month:02d}.csv.gz"
)

# Older versions kept local/private ranges in a separate "IR-LOCAL" list.
# It is now removed after the single IR list is activated.
LEGACY_LOCAL_LIST = f"{COUNTRY}-LOCAL"
LOCAL_PREFIXES = [
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "100.64.0.0/10",
    "127.0.0.0/8",
    "169.254.0.0/16",
]

_PREVIOUS_PUBLIC_COUNT_RE = re.compile(
    r"^# Public Iranian Prefixes: (\d+)", re.MULTILINE
)
_PREVIOUS_COUNT_RE = re.compile(r"^# Total (?:IR )?Prefixes: (\d+)", re.MULTILINE)
_DATE_LINE_RE = re.compile(r"^# Date \(UTC\): .*$", re.MULTILINE)
_GENERATED_DATE_PLACEHOLDER = "# Date (UTC): <ignored>"


class SourceError(RuntimeError):
    pass


def fetch_ripe(country):
    url = "https://stat.ripe.net/data/country-resource-list/data.json"
    params = {
        "resource": country,
        "v4_format": "prefix",
        "sourceapp": "mikrotik-geoip-generator",
    }
    try:
        print("Fetching RIPE...")
        r = requests.get(url, params=params, timeout=TIMEOUT)
        r.raise_for_status()
        data = r.json()
    except (requests.RequestException, ValueError) as e:
        raise SourceError(f"RIPE request failed: {e}") from e

    if not isinstance(data, dict) or data.get("status") != "ok":
        status = data.get("status") if isinstance(data, dict) else type(data).__name__
        raise SourceError(f"RIPE returned unexpected status: {status}")

    data_block = data.get("data")
    resources = data_block.get("resources") if isinstance(data_block, dict) else None
    if not isinstance(resources, dict):
        raise SourceError("RIPE response is missing resources")

    prefixes = set(resources.get("ipv4") or [])
    if not prefixes:
        raise SourceError("RIPE returned no IPv4 prefixes")

    print(f"RIPE: {len(prefixes)} prefixes")
    return prefixes


def fetch_ipdeny(country):
    url = (
        "https://www.ipdeny.com/ipblocks/data/aggregated/"
        f"{country.lower()}-aggregated.zone"
    )
    try:
        print("Fetching IPDeny...")
        r = requests.get(url, timeout=TIMEOUT)
        r.raise_for_status()
    except requests.RequestException as e:
        raise SourceError(f"IPDeny request failed: {e}") from e

    prefixes = {
        line.strip()
        for line in r.text.splitlines()
        if line.strip() and not line.strip().startswith("#")
    }
    if not prefixes:
        raise SourceError("IPDeny returned no prefixes")

    print(f"IPDeny: {len(prefixes)} prefixes")
    return prefixes


def parse_dbip_csv(text, country):
    target = country.upper()
    prefixes = set()
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        parts = [part.strip() for part in line.split(",")]
        if len(parts) < 3 or parts[2].upper() != target:
            continue
        try:
            start = ipaddress.IPv4Address(parts[0])
            end = ipaddress.IPv4Address(parts[1])
        except ValueError:
            continue
        if start > end:
            continue
        prefixes.update(
            str(net) for net in ipaddress.summarize_address_range(start, end)
        )
    return prefixes


def fetch_dbip(country, now=None):
    """Fetch DB-IP IP to Country Lite CSV, falling back to last month."""
    now = now or datetime.now(timezone.utc)
    month = now.replace(day=1, hour=0, minute=0, second=0, microsecond=0)
    candidates = []
    for _ in range(2):
        candidates.append(month)
        month = (month - timedelta(days=1)).replace(day=1)

    last_error = None
    for candidate in candidates:
        url = DBIP_URL_TEMPLATE.format(year=candidate.year, month=candidate.month)
        try:
            print(f"Fetching DB-IP ({candidate:%Y-%m})...")
            r = requests.get(url, timeout=TIMEOUT)
            if r.status_code == 404:
                last_error = f"404 for {url}"
                continue
            r.raise_for_status()
        except requests.RequestException as e:
            raise SourceError(f"DB-IP request failed: {e}") from e

        try:
            text = gzip.decompress(r.content).decode("utf-8")
        except (OSError, UnicodeDecodeError) as e:
            raise SourceError(f"DB-IP response could not be decompressed: {e}") from e

        prefixes = parse_dbip_csv(text, country)
        if not prefixes:
            raise SourceError("DB-IP returned no matching IPv4 prefixes")
        print(f"DB-IP: {len(prefixes)} prefixes (file {candidate:%Y-%m})")
        return prefixes

    raise SourceError(f"DB-IP download unavailable: {last_error}")


def validate_ipv4(prefixes):
    nets, rejected = [], []
    for prefix in prefixes:
        try:
            net = ipaddress.ip_network(prefix, strict=False)
            if net.version == 4:
                nets.append(net)
            else:
                rejected.append(prefix)
        except ValueError:
            rejected.append(prefix)

    if rejected:
        print(f"Warning: {len(rejected)} invalid/non-IPv4 entries skipped, "
              f"e.g. {rejected[:5]}", file=sys.stderr)
    collapsed = ipaddress.collapse_addresses(nets)
    return sorted(collapsed, key=lambda n: (int(n.network_address), n.prefixlen))


def read_previous_prefix_count(path):
    """Return the previous public source prefix count for drop detection."""
    try:
        with open(path, encoding="utf-8") as f:
            content = f.read()
    except OSError:
        return None
    match = _PREVIOUS_PUBLIC_COUNT_RE.search(
        content
    ) or _PREVIOUS_COUNT_RE.search(content)
    return int(match.group(1)) if match else None


def read_previous_prefixes(path):
    """Return the IPv4 prefixes in a previously generated RSC file, or None."""
    try:
        with open(path, encoding="utf-8") as f:
            content = f.read()
    except OSError:
        return None

    prefixes = set()
    for line in content.splitlines():
        line = line.strip()
        if not line.startswith("add "):
            continue
        addr_match = re.search(r"(?:^|\s)address=(\S+)", line)
        list_match = re.search(r"(?:^|\s)list=(\S+)", line)
        if not addr_match or not list_match:
            continue
        if list_match.group(1).strip('"') not in (
            LIST_NAME,
            TEMP_LIST,
            LEGACY_LOCAL_LIST,
        ):
            continue
        try:
            net = ipaddress.ip_network(addr_match.group(1), strict=False)
        except ValueError:
            continue
        if net.version == 4:
            prefixes.add(str(net))
    return prefixes


def sort_prefixes(prefixes):
    def key(prefix):
        net = ipaddress.ip_network(prefix)
        return (int(net.network_address), net.prefixlen)

    return sorted(prefixes, key=key)


def build_report(sources, merged_prefixes, previous_prefixes):
    lines = ["", "Source contribution summary:"]
    for name, prefixes in sources.items():
        others = set()
        for other_name, other_prefixes in sources.items():
            if other_name != name:
                others |= other_prefixes
        exclusive = prefixes - others
        lines.append(
            f"  {name}: {len(prefixes)} fetched, "
            f"{len(exclusive)} not present in other sources"
        )
    lines.append(f"  Combined IR list: {len(merged_prefixes)} IPv4 prefixes")
    lines.append("")

    if previous_prefixes is None:
        lines.append(
            f"Changes vs previous {OUTPUT}: previous list not found or unreadable."
        )
        return "\n".join(lines)

    added = merged_prefixes - previous_prefixes
    removed = previous_prefixes - merged_prefixes
    unchanged = merged_prefixes & previous_prefixes
    lines.append(
        f"Changes vs previous {OUTPUT}: +{len(added)} added, "
        f"-{len(removed)} removed, {len(unchanged)} unchanged"
    )
    if added:
        sample = ", ".join(sort_prefixes(added)[:20])
        more = " ..." if len(added) > 20 else ""
        lines.append(f"  Added: {sample}{more}")
    if removed:
        sample = ", ".join(sort_prefixes(removed)[:20])
        more = " ..." if len(removed) > 20 else ""
        lines.append(f"  Removed: {sample}{more}")
    return "\n".join(lines)


def append_step_summary(report):
    summary_path = os.environ.get("GITHUB_STEP_SUMMARY")
    if not summary_path:
        return
    try:
        with open(summary_path, "a", encoding="utf-8") as f:
            f.write("### Iran IPv4 GeoIP update\n\n")
            f.write("```text\n")
            f.write(report.strip("\n") + "\n")
            f.write("```\n\n")
    except OSError as e:
        print(f"Warning: could not write GitHub step summary: {e}", file=sys.stderr)


def normalize_generated_timestamp(content):
    return _DATE_LINE_RE.sub(_GENERATED_DATE_PLACEHOLDER, content)


def content_unchanged_except_timestamp(path, new_content):
    try:
        with open(path, encoding="utf-8") as f:
            existing = f.read()
    except OSError:
        return False
    return normalize_generated_timestamp(existing) == normalize_generated_timestamp(
        new_content
    )


def write_atomic(path, content):
    directory = os.path.dirname(os.path.abspath(path))
    fd, tmp = tempfile.mkstemp(dir=directory, suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as f:
            f.write(content)
        os.replace(tmp, path)
    except Exception:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def build_rsc(country_nets, local_nets):
    now = datetime.now(timezone.utc)
    local_set = set(local_nets)
    list_nets = sorted(
        set(country_nets) | local_set,
        key=lambda net: (int(net.network_address), net.prefixlen),
    )
    lines = [
        "# ==================================================",
        f"# {COUNTRY} IPv4 List for MikroTik",
        "# Sources: RIPE NCC Country Resource List, IPDeny Aggregated, "
        "DB-IP IP to Country Lite",
        "# DB-IP attribution: IP Geolocation by DB-IP (https://db-ip.com)",
        "# Generated by Hossein Golshan",
        f"# Date (UTC): {now:%Y-%m-%d %H:%M:%S}",
        f"# Public Iranian Prefixes: {len(country_nets)}",
        f"# Local/Private Prefixes: {len(local_nets)}",
        f"# Total {COUNTRY} Prefixes: {len(list_nets)}",
        "# ==================================================",
        "",
        "/ip firewall address-list",
        "",
        "# Build new list under a temporary name",
        f'remove [find list="{TEMP_LIST}"]',
        f'remove [find list="{OLD_LIST}"]',
    ]
    lines += [
        f'add list={TEMP_LIST} address={n} '
        f'comment="{"Iran GeoIP local" if n in local_set else "Iran GeoIP"}"'
        for n in list_nets
    ]

    lines += [
        "",
        "# Activate the new list, then remove the previous entries",
        f':if ([:len [find list="{LIST_NAME}"]] > 0) do={{',
        f'    set [find list="{LIST_NAME}"] list="{OLD_LIST}"',
        "}",
        f'set [find list="{TEMP_LIST}"] list={LIST_NAME}',
        f'remove [find list="{OLD_LIST}"]',
        "",
        "# Local/private ranges are part of IR; remove the legacy separate list",
        f'remove [find list="{LEGACY_LOCAL_LIST}"]',
    ]
    return "\n".join(lines) + "\n"


def main():
    print("======================================")
    print(f"{COUNTRY} MikroTik GeoIP Generator")
    print("Sources: RIPE + IPDeny + DB-IP")
    print("======================================\n")

    sources = {}
    try:
        sources["RIPE"] = fetch_ripe(COUNTRY)
        sources["IPDeny"] = fetch_ipdeny(COUNTRY)
        sources["DB-IP"] = fetch_dbip(COUNTRY)
    except SourceError as e:
        print(f"ERROR: {e}. Aborting; existing {OUTPUT} left untouched.",
              file=sys.stderr)
        sys.exit(1)

    raw = set()
    for prefixes in sources.values():
        raw |= prefixes
    print(f"\nRaw unique prefixes: {len(raw)}")

    country_nets = validate_ipv4(raw)
    if len(country_nets) < MIN_EXPECTED_PREFIXES:
        print(f"ERROR: only {len(country_nets)} prefixes after validation "
              f"(expected >= {MIN_EXPECTED_PREFIXES}). Aborting; "
              f"existing {OUTPUT} left untouched.", file=sys.stderr)
        sys.exit(1)

    previous_count = read_previous_prefix_count(OUTPUT)
    if previous_count:
        minimum = math.ceil(previous_count * (1 - MAX_PREFIX_DROP_RATIO))
        if len(country_nets) < minimum:
            print(f"ERROR: prefix count dropped from {previous_count} to "
                  f"{len(country_nets)} (minimum allowed: {minimum}). "
                  f"Aborting; existing {OUTPUT} left untouched.",
                  file=sys.stderr)
            sys.exit(1)

    local_nets = validate_ipv4(LOCAL_PREFIXES)
    list_nets = set(country_nets) | set(local_nets)
    merged_prefixes = {str(net) for net in list_nets}
    previous_prefixes = read_previous_prefixes(OUTPUT)
    report = build_report(sources, merged_prefixes, previous_prefixes)
    print(report)
    append_step_summary(report)

    content = build_rsc(country_nets, local_nets)

    if content_unchanged_except_timestamp(OUTPUT, content):
        print(f"\nNo prefix or metadata changes; keeping existing {OUTPUT} "
              "and its timestamp.")
    else:
        write_atomic(OUTPUT, content)

    print("\nDone.")
    print(f"Generated file: {OUTPUT}")
    print(
        f"Final {COUNTRY} prefixes: {len(list_nets)} "
        f"({len(country_nets)} public + {len(local_nets)} local/private)"
    )


if __name__ == "__main__":
    main()
