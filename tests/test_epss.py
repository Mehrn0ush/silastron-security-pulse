from __future__ import annotations

import gzip
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path

from silastron_pulse.adapters.epss import (
    EPSS_BLOCKER,
    REDISTRIBUTION_CLEARED,
    collect_epss,
    parse_epss_api_payload,
)
from silastron_pulse.constants import EPSS_CSV_URL, EPSS_FAQ_URL, EPSS_HOME_URL, EPSS_USAGE_AGREEMENT_URL
from silastron_pulse.errors import FetchError, ValidationError
from silastron_pulse.http import MapFetcher
from silastron_pulse.pipeline import collect
from tests.support import fetch_result, fixture_bytes, frozen_clock, load_fixture_json, test_config, valid_fetcher


class EpssAdapterTests(unittest.TestCase):
    def test_redistribution_is_cleared_and_collection_matches_kev_ids(self) -> None:
        self.assertTrue(REDISTRIBUTION_CLEARED)
        result = collect_epss(
            ["CVE-2099-0001", "CVE-2099-0002", "CVE-2099-0003"],
            valid_fetcher(),
            test_config(Path(".")),
        )
        self.assertEqual(result.meta.status, "degraded")
        self.assertEqual(result.records["CVE-2099-0001"].status, "ok")
        self.assertEqual(result.records["CVE-2099-0001"].score, 0.12345)
        self.assertEqual(result.records["CVE-2099-0001"].percentile, 0.9)
        self.assertEqual(result.records["CVE-2099-0002"].score, 0.01)
        self.assertEqual(result.records["CVE-2099-0003"].status, "unavailable")
        self.assertIn(EPSS_HOME_URL, result.meta.notes or "")
        self.assertIn("not endorsed", (result.meta.notes or "").lower())

    def test_gzip_csv_is_accepted(self) -> None:
        body = gzip.compress(fixture_bytes("epss_scores_current.csv"))
        fetcher = MapFetcher(
            {
                EPSS_CSV_URL: replace(
                    fetch_result(EPSS_CSV_URL, "epss_scores_current.csv"),
                    body=body,
                ),
            }
        )
        result = collect_epss(
            ["CVE-2099-0001"],
            fetcher,
            test_config(Path(".")),
        )
        self.assertEqual(result.records["CVE-2099-0001"].status, "ok")

    def test_fetch_failure_does_not_raise(self) -> None:
        fetcher = MapFetcher({EPSS_CSV_URL: FetchError("boom", retryable=False)})
        result = collect_epss(
            ["CVE-2099-0001"],
            fetcher,
            test_config(Path(".")),
        )
        self.assertEqual(result.meta.status, "unavailable")
        self.assertEqual(result.records, {})

    def test_disabled_path_still_exists_when_enabled_false(self) -> None:
        result = collect_epss(["CVE-2099-0001"], enabled=False)
        self.assertEqual(result.meta.status, "disabled")
        self.assertIn("disabled", (result.meta.error or "").lower())
        self.assertEqual(result.records, {})

    def test_parser_accepts_valid_fixture(self) -> None:
        record = parse_epss_api_payload(load_fixture_json("epss_valid.json"), "CVE-2099-0001")
        self.assertEqual(record.score, 0.1234)
        self.assertEqual(record.percentile, 0.9)
        self.assertEqual(record.cve_id, "CVE-2099-0001")

    def test_parser_rejects_wrong_cve(self) -> None:
        with self.assertRaises(ValidationError):
            parse_epss_api_payload(load_fixture_json("epss_valid.json"), "CVE-2099-0002")

    def test_parser_rejects_out_of_range_scores(self) -> None:
        payload = {
            "data": [
                {
                    "cve": "CVE-2099-0001",
                    "epss": "1.2",
                    "percentile": "0.1",
                    "date": "2099-01-01",
                }
            ]
        }
        with self.assertRaises(ValidationError):
            parse_epss_api_payload(payload, "CVE-2099-0001")

    def test_permission_urls_remain_current(self) -> None:
        self.assertEqual(EPSS_USAGE_AGREEMENT_URL, EPSS_FAQ_URL)
        self.assertEqual(EPSS_FAQ_URL, "https://www.first.org/epss/faq")
        self.assertIn("docs/licenses/first-epss-permission.md", EPSS_BLOCKER or "docs/licenses/first-epss-permission.md")

    def test_pipeline_publishes_epss_score_and_percentile(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            result = collect(
                config=test_config(Path(tmp)),
                fetcher=valid_fetcher(),
                clock=frozen_clock(),
            )
        assert result.snapshot is not None
        self.assertTrue(result.snapshot["summary"]["epss_enabled"])
        self.assertEqual(result.snapshot["sources"]["epss"]["status"], "ok")
        self.assertIn(EPSS_HOME_URL, result.snapshot["attribution"]["epss"])
        for record in result.snapshot["records"]:
            self.assertEqual(record["epss"]["status"], "ok")
            self.assertIsNotNone(record["epss"]["score"])
            self.assertIsNotNone(record["epss"]["percentile"])
            probability = record["signals"]["estimated_exploitation_probability"]
            self.assertEqual(probability["basis"], "first_epss")
            self.assertEqual(probability["value"], record["epss"]["score"])
            self.assertEqual(probability["percentile"], record["epss"]["percentile"])


if __name__ == "__main__":
    unittest.main()
