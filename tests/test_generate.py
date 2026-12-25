import contextlib
import gzip
import io
import ipaddress
import os
import sys
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import generate


class FakeResponse:
    def __init__(self, json_data=None, text="", content=b"", status_code=200):
        self._json_data = json_data
        self.text = text
        self.content = content
        self.status_code = status_code

    def raise_for_status(self):
        if self.status_code >= 400:
            raise generate.requests.HTTPError(f"HTTP {self.status_code}")

    def json(self):
        return self._json_data


def gzip_text(text):
    return gzip.compress(text.encode("utf-8"))


class FakeDatetime(datetime):
    current = datetime(2030, 1, 2, 3, 4, 5, tzinfo=timezone.utc)

    @classmethod
    def now(cls, tz=None):
        if tz is None:
            return cls.current.replace(tzinfo=None)
        return cls.current.astimezone(tz)


class RepositoryContractTests(unittest.TestCase):
    def test_output_filename_matches_installer_workflow_and_readme(self):
        self.assertEqual(generate.OUTPUT, "iran_ipv4.rsc")
        self.assertEqual(generate.LEGACY_LOCAL_LIST, "IR-LOCAL")

        installer = (ROOT / "install.rsc").read_text(encoding="utf-8")
        workflow = (ROOT / ".github" / "workflows" / "update.yml").read_text(
            encoding="utf-8"
        )
        readme = (ROOT / "README.md").read_text(encoding="utf-8")

        self.assertIn("check-certificate=yes-without-crl", readme)
        self.assertIn("Iran GeoIP local", readme)
        self.assertNotIn("| `IR-LOCAL` |", readme)
        self.assertIn("iran_ipv4.rsc", installer)
        self.assertIn("git add iran_ipv4.rsc", workflow)
        self.assertNotIn("|| exit 0", workflow)
        self.assertIn("iran_ipv4.rsc", readme)

    def test_installer_uses_verified_tls_everywhere(self):
        installer = (ROOT / "install.rsc").read_text(encoding="utf-8")

        self.assertNotIn("check-certificate=no", installer)
        self.assertGreaterEqual(
            installer.count("check-certificate=yes-without-crl"), 2
        )
        self.assertIn("[/file get $tempId size]", installer)
        self.assertGreaterEqual(installer.count(":set downloaded false"), 4)

    def test_installer_refreshes_script_and_existing_scheduler(self):
        installer = (ROOT / "install.rsc").read_text(encoding="utf-8")

        self.assertIn("/system script remove [find where name=$scriptName]", installer)
        self.assertIn("/system script add", installer)
        self.assertIn(
            "/system scheduler set [find where name=$schedulerName]", installer
        )
        self.assertIn("schedulerEvent", installer)

    def test_workflow_runs_tests_and_has_concurrency(self):
        workflow = (ROOT / ".github" / "workflows" / "update.yml").read_text(
            encoding="utf-8"
        )

        self.assertIn("python -m unittest discover -s tests -v", workflow)
        self.assertIn("concurrency:", workflow)
        self.assertIn("requirements.txt", workflow)

    def test_dbip_attribution_and_docs_are_present(self):
        readme = (ROOT / "README.md").read_text(encoding="utf-8")
        generator = (ROOT / "generate.py").read_text(encoding="utf-8")

        self.assertIn("DB-IP", readme)
        self.assertIn("db-ip.com", readme)
        self.assertIn("CC BY 4.0", readme)
        self.assertIn("db-ip.com", generator)
        self.assertTrue((ROOT / "requirements-test.txt").is_file())
        self.assertTrue(
            (ROOT / ".github" / "workflows" / "routeros-integration.yml").is_file()
        )

    def test_routeros_integration_test_contract(self):
        script = (ROOT / "tests" / "routeros_integration.py").read_text(
            encoding="utf-8"
        )

        self.assertIn("mikrotik/chr", script)
        self.assertIn("install_test.rsc", script)
        self.assertIn("Iran GeoIP: list updated", script)
        self.assertIn("IR-LOCAL", script)
        self.assertIn("LOCAL", script)


class GeneratorUnitTests(unittest.TestCase):
    def test_validate_ipv4_collapses_sorts_and_rejects_invalid(self):
        nets = generate.validate_ipv4(
            [
                "192.168.1.0/24",
                "192.168.0.0/24",
                "10.0.0.1/8",
                "2001:db8::/32",
                "not-a-prefix",
            ]
        )

        self.assertEqual(
            [str(n) for n in nets], ["10.0.0.0/8", "192.168.0.0/23"]
        )

    def test_build_rsc_uses_single_list_with_local_comment_and_legacy_cleanup(self):
        country_nets = generate.validate_ipv4(["2.144.0.0/14", "5.22.0.0/17"])
        local_nets = generate.validate_ipv4(generate.LOCAL_PREFIXES)

        rsc = generate.build_rsc(country_nets, local_nets)

        self.assertIn(
            'add list=IR-new address=2.144.0.0/14 comment="Iran GeoIP"', rsc
        )
        self.assertIn(
            'add list=IR-new address=10.0.0.0/8 comment="Iran GeoIP local"', rsc
        )
        self.assertNotIn("add list=IR-LOCAL", rsc)
        self.assertNotIn('remove [find list="LOCAL"]', rsc)
        self.assertIn('remove [find list="IR-LOCAL"]', rsc)
        self.assertIn(":if ([:len [find list=\"IR\"]] > 0) do={", rsc)
        self.assertIn('set [find list="IR"] list="IR-old"', rsc)
        self.assertEqual(rsc.count('set [find list="IR-new"] list=IR'), 1)
        self.assertIn('remove [find list="IR-old"]', rsc)
        self.assertIn("# Public Iranian Prefixes: 2", rsc)
        self.assertIn("# Local/Private Prefixes: 6", rsc)
        self.assertIn("# Total IR Prefixes: 8", rsc)

        # The old list must only be removed after the new list is activated,
        # and the legacy separate local list only after that switch.
        activated = rsc.index('set [find list="IR-new"] list=IR')
        self.assertLess(activated, rsc.rindex('remove [find list="IR-old"]'))
        self.assertLess(activated, rsc.index('remove [find list="IR-LOCAL"]'))

    def test_read_previous_prefix_count_supports_old_and_new_headers(self):
        with tempfile.TemporaryDirectory() as tmp:
            old_file = Path(tmp) / "old.rsc"
            old_file.write_text("# Total Prefixes: 1753\n", encoding="utf-8")
            new_file = Path(tmp) / "new.rsc"
            new_file.write_text(
                "# Public Iranian Prefixes: 1751\n"
                "# Local/Private Prefixes: 6\n"
                "# Total IR Prefixes: 1757\n",
                encoding="utf-8",
            )

            self.assertEqual(generate.read_previous_prefix_count(old_file), 1753)
            self.assertEqual(generate.read_previous_prefix_count(new_file), 1751)
            self.assertIsNone(
                generate.read_previous_prefix_count(Path(tmp) / "missing.rsc")
            )

    def test_read_previous_prefixes_supports_old_and_new_formats(self):
        content = "\n".join(
            [
                'add address=2.57.3.0/24 list=IR comment="Iran GeoIP"',
                'add list=IR-new address=5.22.0.0/17 comment="Iran GeoIP"',
                'add list=IR-LOCAL address=10.0.0.0/8 comment="Iran GeoIP local"',
                'add list=LOCAL address=192.168.1.0/24 comment="user"',
                "not a prefix line",
            ]
        )
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "iran_ipv4.rsc"
            path.write_text(content, encoding="utf-8")

            prefixes = generate.read_previous_prefixes(path)

        self.assertEqual(
            prefixes, {"2.57.3.0/24", "5.22.0.0/17", "10.0.0.0/8"}
        )
        self.assertIsNone(
            generate.read_previous_prefixes(Path(tmp) / "missing.rsc")
        )

    @mock.patch("generate.requests.get")
    def test_fetch_ripe_success(self, mock_get):
        mock_get.return_value = FakeResponse(
            json_data={
                "status": "ok",
                "data": {"resources": {"ipv4": ["2.144.0.0/14"]}},
            }
        )

        prefixes = generate.fetch_ripe("IR")

        self.assertEqual(prefixes, {"2.144.0.0/14"})
        self.assertEqual(mock_get.call_args.kwargs["params"]["resource"], "IR")

    @mock.patch("generate.requests.get")
    def test_fetch_ripe_unexpected_status_raises_source_error(self, mock_get):
        mock_get.return_value = FakeResponse(json_data={"status": "error"})

        with contextlib.redirect_stdout(io.StringIO()):
            with self.assertRaises(generate.SourceError):
                generate.fetch_ripe("IR")

    @mock.patch("generate.requests.get")
    def test_fetch_ipdeny_parses_zone_file(self, mock_get):
        mock_get.return_value = FakeResponse(
            text="# comment\n\n2.144.0.0/14\n5.22.0.0/17\n"
        )

        prefixes = generate.fetch_ipdeny("IR")

        self.assertEqual(prefixes, {"2.144.0.0/14", "5.22.0.0/17"})

    @mock.patch("generate.requests.get")
    def test_fetch_ipdeny_empty_response_raises_source_error(self, mock_get):
        mock_get.return_value = FakeResponse(text="# nothing here\n")

        with contextlib.redirect_stdout(io.StringIO()):
            with self.assertRaises(generate.SourceError):
                generate.fetch_ipdeny("IR")

    @mock.patch("generate.requests.get")
    def test_fetch_dbip_parses_csv_ranges(self, mock_get):
        csv_text = "\n".join(
            [
                "2.57.3.0,2.57.3.255,IR",
                "5.22.0.0,5.22.1.255,IR",
                "8.8.8.0,8.8.8.255,US",
                "2001:db8::,2001:db8::ffff,IR",
                "bad,line,IR",
                "9.9.9.9,9.9.9.1,IR",
            ]
        )
        mock_get.return_value = FakeResponse(content=gzip_text(csv_text))

        prefixes = generate.fetch_dbip(
            "IR", now=datetime(2026, 12, 25, tzinfo=timezone.utc)
        )

        self.assertEqual(
            prefixes, {"2.57.3.0/24", "5.22.0.0/23"}
        )
        self.assertIn("2026-12", mock_get.call_args.args[0])

    @mock.patch("generate.requests.get")
    def test_fetch_dbip_falls_back_to_previous_month(self, mock_get):
        csv_text = "2.57.3.0,2.57.3.255,IR\n"
        mock_get.side_effect = [
            FakeResponse(status_code=404),
            FakeResponse(content=gzip_text(csv_text)),
        ]

        prefixes = generate.fetch_dbip(
            "IR", now=datetime(2026, 1, 2, tzinfo=timezone.utc)
        )

        self.assertEqual(prefixes, {"2.57.3.0/24"})
        urls = [call.args[0] for call in mock_get.call_args_list]
        self.assertIn("dbip-country-lite-2026-01.csv.gz", urls[0])
        self.assertIn("dbip-country-lite-2025-12.csv.gz", urls[1])

    @mock.patch("generate.requests.get")
    def test_fetch_dbip_errors_when_no_matching_prefixes(self, mock_get):
        mock_get.return_value = FakeResponse(
            content=gzip_text("8.8.8.0,8.8.8.255,US\n")
        )

        with contextlib.redirect_stdout(io.StringIO()):
            with self.assertRaises(generate.SourceError):
                generate.fetch_dbip(
                    "IR", now=datetime(2026, 12, 25, tzinfo=timezone.utc)
                )

    @mock.patch("generate.requests.get")
    def test_fetch_dbip_errors_on_invalid_gzip(self, mock_get):
        mock_get.return_value = FakeResponse(content=b"not gzip data")

        with contextlib.redirect_stdout(io.StringIO()):
            with self.assertRaises(generate.SourceError):
                generate.fetch_dbip(
                    "IR", now=datetime(2026, 12, 25, tzinfo=timezone.utc)
                )

    @mock.patch("generate.requests.get")
    def test_fetch_dbip_errors_when_both_months_missing(self, mock_get):
        mock_get.side_effect = [
            FakeResponse(status_code=404),
            FakeResponse(status_code=404),
        ]

        with contextlib.redirect_stdout(io.StringIO()):
            with self.assertRaises(generate.SourceError):
                generate.fetch_dbip(
                    "IR", now=datetime(2026, 12, 25, tzinfo=timezone.utc)
                )

    def test_build_report_reports_sources_and_changes(self):
        sources = {
            "RIPE": {"2.144.0.0/14", "5.22.0.0/17"},
            "IPDeny": {"5.22.0.0/17"},
            "DB-IP": {"5.22.0.0/17", "185.0.0.0/24"},
        }
        previous = {"2.144.0.0/14", "9.9.9.0/24"}

        report = generate.build_report(
            sources,
            merged_prefixes={
                "2.144.0.0/14",
                "5.22.0.0/17",
                "185.0.0.0/24",
            },
            previous_prefixes=previous,
        )

        self.assertIn("RIPE: 2 fetched, 1 not present in other sources", report)
        self.assertIn("IPDeny: 1 fetched, 0 not present in other sources", report)
        self.assertIn("DB-IP: 2 fetched, 1 not present in other sources", report)
        self.assertIn("+2 added, -1 removed, 1 unchanged", report)
        self.assertIn("Added: 5.22.0.0/17, 185.0.0.0/24", report)
        self.assertIn("Removed: 9.9.9.0/24", report)

    def test_build_report_handles_missing_previous_list(self):
        report = generate.build_report(
            {"RIPE": {"2.144.0.0/14"}},
            merged_prefixes={"2.144.0.0/14"},
            previous_prefixes=None,
        )

        self.assertIn("previous list not found or unreadable", report)

    def test_timestamp_normalization(self):
        first = "# Date (UTC): 2030-01-01 00:00:00\nTotal: 1\n"
        second = "# Date (UTC): 2030-02-01 12:00:00\nTotal: 1\n"

        self.assertEqual(
            generate.normalize_generated_timestamp(first),
            generate.normalize_generated_timestamp(second),
        )


class GeneratorMainTests(unittest.TestCase):
    def _write_output(self, tmp):
        output = Path(tmp) / "iran_ipv4.rsc"
        output.write_text("OLD CONTENT\n", encoding="utf-8")
        return output

    def test_source_failure_aborts_and_keeps_existing_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            output = self._write_output(tmp)

            with (
                mock.patch.object(generate, "OUTPUT", str(output)),
                mock.patch.object(
                    generate,
                    "fetch_ripe",
                    side_effect=generate.SourceError("RIPE down"),
                ),
                mock.patch.object(generate, "fetch_ipdeny") as mock_ipdeny,
                mock.patch.object(generate, "fetch_dbip") as mock_dbip,
                contextlib.redirect_stdout(io.StringIO()),
                contextlib.redirect_stderr(io.StringIO()),
            ):
                with self.assertRaises(SystemExit) as raised:
                    generate.main()

            self.assertEqual(raised.exception.code, 1)
            mock_ipdeny.assert_not_called()
            mock_dbip.assert_not_called()
            self.assertEqual(output.read_text(encoding="utf-8"), "OLD CONTENT\n")

    def test_large_prefix_drop_aborts_and_keeps_existing_file(self):
        # 1200 non-adjacent /16 prefixes: above the absolute minimum, but more
        # than 20% below the previous count of 1751.
        ripe = {
            str(ipaddress.ip_network((0x0A000000 + (i << 17), 16)))
            for i in range(1200)
        }
        ipdeny = {"1.2.3.0/24"}
        dbip = {"1.2.3.0/24"}

        with tempfile.TemporaryDirectory() as tmp:
            output = Path(tmp) / "iran_ipv4.rsc"
            original = "# Total IR Prefixes: 1751\n"
            output.write_text(original, encoding="utf-8")

            with (
                mock.patch.object(generate, "OUTPUT", str(output)),
                mock.patch.object(generate, "fetch_ripe", return_value=ripe),
                mock.patch.object(generate, "fetch_ipdeny", return_value=ipdeny),
                mock.patch.object(generate, "fetch_dbip", return_value=dbip),
                contextlib.redirect_stdout(io.StringIO()),
                contextlib.redirect_stderr(io.StringIO()),
            ):
                with self.assertRaises(SystemExit) as raised:
                    generate.main()

            self.assertEqual(raised.exception.code, 1)
            self.assertEqual(output.read_text(encoding="utf-8"), original)

    def test_successful_run_writes_configured_output(self):
        ripe = {"2.144.0.0/14", "5.22.0.0/17"}
        ipdeny = {"5.22.0.0/17", "2.144.0.0/14"}
        dbip = {"5.22.0.0/17"}

        with tempfile.TemporaryDirectory() as tmp:
            output = Path(tmp) / "iran_ipv4.rsc"

            with (
                mock.patch.object(generate, "OUTPUT", str(output)),
                mock.patch.object(generate, "MIN_EXPECTED_PREFIXES", 1),
                mock.patch.object(generate, "fetch_ripe", return_value=ripe),
                mock.patch.object(generate, "fetch_ipdeny", return_value=ipdeny),
                mock.patch.object(generate, "fetch_dbip", return_value=dbip),
                contextlib.redirect_stdout(io.StringIO()),
                contextlib.redirect_stderr(io.StringIO()),
            ):
                generate.main()

            content = output.read_text(encoding="utf-8")
            self.assertIn(
                'add list=IR-new address=2.144.0.0/14 comment="Iran GeoIP"',
                content,
            )
            self.assertIn(
                'add list=IR-new address=10.0.0.0/8 comment="Iran GeoIP local"',
                content,
            )
            self.assertNotIn("add list=IR-LOCAL", content)
            self.assertNotIn('remove [find list="LOCAL"]', content)
            self.assertIn('remove [find list="IR-LOCAL"]', content)
            self.assertIn("# Public Iranian Prefixes: 2", content)
            self.assertIn("# Local/Private Prefixes: 6", content)
            self.assertIn("# Total IR Prefixes: 8", content)
            self.assertIn("DB-IP IP to Country Lite", content)
            self.assertIn("IP Geolocation by DB-IP", content)

    def test_main_reports_changes_and_writes_github_step_summary(self):
        with tempfile.TemporaryDirectory() as tmp:
            output = Path(tmp) / "iran_ipv4.rsc"
            old_content = "\n".join(
                [
                    "# Total IR Prefixes: 2",
                    'add list=IR address=1.1.1.0/24 comment="Iran GeoIP"',
                    'add list=IR address=9.9.9.0/24 comment="Iran GeoIP"',
                    "",
                ]
            )
            output.write_text(old_content, encoding="utf-8")
            summary = Path(tmp) / "summary.md"

            stdout = io.StringIO()
            with (
                mock.patch.object(generate, "OUTPUT", str(output)),
                mock.patch.object(generate, "MIN_EXPECTED_PREFIXES", 1),
                mock.patch.object(
                    generate,
                    "fetch_ripe",
                    return_value={"1.1.1.0/24", "2.2.2.0/24"},
                ),
                mock.patch.object(
                    generate,
                    "fetch_ipdeny",
                    return_value={"2.2.2.0/24"},
                ),
                mock.patch.object(
                    generate,
                    "fetch_dbip",
                    return_value={"2.2.2.0/24", "3.3.3.0/24"},
                ),
                mock.patch.dict(os.environ, {"GITHUB_STEP_SUMMARY": str(summary)}),
                contextlib.redirect_stdout(stdout),
                contextlib.redirect_stderr(io.StringIO()),
            ):
                generate.main()

            printed = stdout.getvalue()
            summary_text = summary.read_text(encoding="utf-8")
            self.assertIn("Source contribution summary:", printed)
            self.assertIn("DB-IP: 2 fetched", printed)
            self.assertIn("Combined IR list: 9 IPv4 prefixes", printed)
            self.assertIn("+8 added, -1 removed, 1 unchanged", printed)
            self.assertIn("Iran IPv4 GeoIP update", summary_text)
            self.assertIn("+8 added, -1 removed, 1 unchanged", summary_text)
            self.assertIn("# Total IR Prefixes: 9", output.read_text(encoding="utf-8"))

    def test_timestamp_preserved_when_prefixes_unchanged(self):
        sources = {
            "RIPE": {"2.144.0.0/14", "5.22.0.0/17"},
            "IPDeny": {"5.22.0.0/17"},
            "DB-IP": {"185.0.0.0/24"},
        }

        def run_main(output, current_sources, now):
            FakeDatetime.current = now
            with (
                mock.patch.object(generate, "OUTPUT", str(output)),
                mock.patch.object(generate, "MIN_EXPECTED_PREFIXES", 1),
                mock.patch.object(
                    generate, "fetch_ripe", return_value=current_sources["RIPE"]
                ),
                mock.patch.object(
                    generate, "fetch_ipdeny", return_value=current_sources["IPDeny"]
                ),
                mock.patch.object(
                    generate, "fetch_dbip", return_value=current_sources["DB-IP"]
                ),
                mock.patch.object(generate, "datetime", FakeDatetime),
                contextlib.redirect_stdout(io.StringIO()),
                contextlib.redirect_stderr(io.StringIO()),
            ):
                generate.main()

        with tempfile.TemporaryDirectory() as tmp:
            output = Path(tmp) / "iran_ipv4.rsc"

            run_main(
                output,
                sources,
                datetime(2030, 1, 2, 3, 4, 5, tzinfo=timezone.utc),
            )
            first = output.read_text(encoding="utf-8")
            self.assertIn("# Date (UTC): 2030-01-02 03:04:05", first)

            run_main(
                output,
                sources,
                datetime(2030, 2, 3, 4, 5, 6, tzinfo=timezone.utc),
            )
            second = output.read_text(encoding="utf-8")
            self.assertEqual(first, second)
            self.assertIn("# Date (UTC): 2030-01-02 03:04:05", second)

            changed = {
                "RIPE": sources["RIPE"] | {"9.9.9.0/24"},
                "IPDeny": sources["IPDeny"],
                "DB-IP": sources["DB-IP"],
            }
            run_main(
                output,
                changed,
                datetime(2030, 3, 4, 5, 6, 7, tzinfo=timezone.utc),
            )
            third = output.read_text(encoding="utf-8")
            self.assertIn("# Date (UTC): 2030-03-04 05:06:07", third)
            self.assertIn("add list=IR-new address=9.9.9.0/24", third)


if __name__ == "__main__":
    unittest.main()
