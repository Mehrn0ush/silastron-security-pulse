"""FIRST EPSS adapter.

EPSS score and percentile are republished only while REDISTRIBUTION_CLEARED
is True, under the written permission recorded in
docs/licenses/first-epss-permission.md. Collection is optional enrichment:
failure never blocks verified KEV publication.
"""

from __future__ import annotations

import csv
import gzip
import io
import zlib
from dataclasses import dataclass
from typing import Any

from silastron_pulse.config import PulseConfig
from silastron_pulse.constants import (
    EPSS_ATTRIBUTION,
    EPSS_CSV_URL,
    EPSS_HOME_URL,
    EPSS_PARSER_VERSION,
)
from silastron_pulse.errors import FetchError, ValidationError
from silastron_pulse.http import Fetcher
from silastron_pulse.ids import parse_cve_id
from silastron_pulse.jsonutil import dump_canonical, sha256_bytes
from silastron_pulse.models import EpssRecord, SourceMeta, SourceStatus

# Cleared by the written FIRST/Empirical Security permission recorded in
# docs/licenses/first-epss-permission.md. Do not flip without updating that
# document through a reviewed pull request. Not an environment variable.
REDISTRIBUTION_CLEARED = True

EPSS_LICENSE = (
    "FIRST EPSS public use with requested attribution; republication in this "
    "public JSON feed permitted under written determination dated 2026-12-10 "
    "(docs/licenses/first-epss-permission.md)"
)

EPSS_BLOCKER = (
    "EPSS republication is disabled in this build. See "
    "docs/licenses/first-epss-permission.md and REDISTRIBUTION_CLEARED."
)


@dataclass(frozen=True)
class EpssResult:
    meta: SourceMeta
    records: dict[str, EpssRecord]
    metrics: dict[str, Any] | None = None


def collect_epss(
    cve_ids: list[str],
    fetcher: Fetcher | None = None,
    config: PulseConfig | None = None,
    *,
    enabled: bool | None = None,
) -> EpssResult:
    """Collect EPSS for the given KEV identifiers.

    When redistribution is cleared, fetches the daily CSV and joins by CVE ID.
    Missing or failed EPSS never invalidates KEV. Retrieval time comes from the
    HTTP fetch result, not a separate wall-clock read.
    """
    want_enabled = REDISTRIBUTION_CLEARED if enabled is None else bool(enabled)
    if want_enabled and not REDISTRIBUTION_CLEARED:
        want_enabled = False
    if not want_enabled:
        return _disabled_result()
    if fetcher is None or config is None:
        return _unavailable_result(
            "EPSS collection requires an HTTPS fetcher and config",
            requested=len({parse_cve_id(item) for item in cve_ids}),
        )
    unique_ids = sorted({parse_cve_id(item) for item in cve_ids})
    if not unique_ids:
        return _unavailable_result("No KEV identifiers were submitted for EPSS enrichment", requested=0)
    try:
        response = fetcher.get(EPSS_CSV_URL, max_bytes=config.max_epss_bytes)
    except FetchError as exc:
        return _unavailable_result(
            f"EPSS CSV fetch failed: {exc}",
            requested=len(unique_ids),
        )
    retrieved_at = response.retrieved_at
    try:
        text, score_date = _decode_epss_csv(response.body, max_bytes=config.max_epss_bytes)
        matched = _parse_epss_csv(text, wanted=set(unique_ids), score_date_fallback=score_date)
    except ValidationError as exc:
        return _unavailable_result(
            str(exc),
            requested=len(unique_ids),
            retrieved_at=retrieved_at,
        )
    records: dict[str, EpssRecord] = {}
    for cve_id in unique_ids:
        row = matched.get(cve_id)
        if row is None:
            records[cve_id] = EpssRecord(
                status="unavailable",
                cve_id=cve_id,
                notes="No EPSS row was present for this CVE in the daily CSV.",
            )
            continue
        records[cve_id] = EpssRecord(
            status="ok",
            cve_id=cve_id,
            score=row["score"],
            percentile=row["percentile"],
            score_date=row["score_date"],
            notes=EPSS_ATTRIBUTION,
        )
    ok = sum(1 for item in records.values() if item.status == "ok")
    unavailable = len(records) - ok
    if ok == 0:
        status: SourceStatus = "unavailable"
        notes = (
            "EPSS enrichment is unavailable for the requested KEV identifiers. "
            "Verified CISA KEV records remain eligible for publication. "
            + EPSS_ATTRIBUTION
        )
        error = "No requested CVE IDs were present in the EPSS CSV"
    elif unavailable:
        status = "degraded"
        notes = (
            f"EPSS available for {ok} of {len(records)} KEV records. "
            "Missing rows stay unavailable and do not invalidate KEV data. "
            + EPSS_ATTRIBUTION
        )
        error = None
    else:
        status = "ok"
        notes = (
            "EPSS daily CSV enrichment completed for the scheduled identifier set. "
            + EPSS_ATTRIBUTION
        )
        error = None
    comparable = [
        {
            "cve_id": records[key].cve_id,
            "status": records[key].status,
            "score": records[key].score,
            "percentile": records[key].percentile,
            "score_date": records[key].score_date,
        }
        for key in sorted(records)
    ]
    digest = sha256_bytes(dump_canonical(comparable).encode("utf-8"))
    score_dates = sorted(
        {item.score_date for item in records.values() if item.score_date}
    )
    meta = SourceMeta(
        id="first-epss",
        name="FIRST Exploit Prediction Scoring System",
        status=status,
        url=EPSS_CSV_URL,
        retrieved_at=retrieved_at,
        source_published_at=score_dates[-1] if score_dates else None,
        source_updated_at=score_dates[-1] if score_dates else None,
        source_revision=score_dates[-1] if score_dates else None,
        parser_version=EPSS_PARSER_VERSION,
        schema_version="epss-csv-v1",
        license=EPSS_LICENSE,
        content_sha256=digest,
        notes=notes,
        error=error,
    )
    return EpssResult(
        meta=meta,
        records=records,
        metrics={
            "requested": len(unique_ids),
            "matched": ok,
            "unavailable": unavailable,
            "csv_sha256": sha256_bytes(response.body),
            "source_url": EPSS_CSV_URL,
        },
    )


def unavailable_record(cve_id: str) -> EpssRecord:
    return EpssRecord(
        status="unavailable",
        cve_id=parse_cve_id(cve_id),
        notes="EPSS is unavailable for this CVE.",
    )


def parse_epss_api_payload(payload: object, expected_cve_id: str) -> EpssRecord:
    """Parse a FIRST EPSS API-shaped document (fixtures / tests)."""
    expected = parse_cve_id(expected_cve_id)
    if not isinstance(payload, dict):
        raise ValidationError("EPSS payload must be an object")
    rows = payload.get("data")
    if not isinstance(rows, list) or not rows:
        raise ValidationError("EPSS payload has no data rows")
    if len(rows) != 1:
        raise ValidationError("EPSS payload must contain exactly one row for a CVE lookup")
    row = rows[0]
    if not isinstance(row, dict):
        raise ValidationError("EPSS row must be an object")
    actual = parse_cve_id(row.get("cve"))
    if actual != expected:
        raise ValidationError(f"EPSS row CVE {actual} does not match requested {expected}")
    score = _parse_unit_interval(row.get("epss"), "epss")
    percentile = _parse_unit_interval(row.get("percentile"), "percentile")
    date = row.get("date")
    if not isinstance(date, str) or not date:
        raise ValidationError("EPSS row is missing date")
    return EpssRecord(
        status="ok",
        cve_id=expected,
        score=score,
        percentile=percentile,
        score_date=date,
        notes=EPSS_ATTRIBUTION,
    )


def _disabled_result() -> EpssResult:
    meta = SourceMeta(
        id="first-epss",
        name="FIRST Exploit Prediction Scoring System",
        status="disabled",
        url=EPSS_HOME_URL,
        retrieved_at=None,
        source_published_at=None,
        source_updated_at=None,
        source_revision=None,
        parser_version=EPSS_PARSER_VERSION,
        schema_version=None,
        license=EPSS_LICENSE,
        content_sha256=None,
        notes=EPSS_ATTRIBUTION,
        error=EPSS_BLOCKER,
    )
    return EpssResult(meta=meta, records={})


def _unavailable_result(
    message: str,
    *,
    requested: int,
    retrieved_at: str | None = None,
) -> EpssResult:
    meta = SourceMeta(
        id="first-epss",
        name="FIRST Exploit Prediction Scoring System",
        status="unavailable",
        url=EPSS_CSV_URL,
        retrieved_at=retrieved_at,
        source_published_at=None,
        source_updated_at=None,
        source_revision=None,
        parser_version=EPSS_PARSER_VERSION,
        schema_version="epss-csv-v1",
        license=EPSS_LICENSE,
        content_sha256=None,
        notes=(
            "EPSS enrichment is unavailable. Verified CISA KEV records remain "
            "eligible for publication. " + EPSS_ATTRIBUTION
        ),
        error=message,
    )
    return EpssResult(
        meta=meta,
        records={},
        metrics={"requested": requested, "matched": 0, "unavailable": requested},
    )


def _decode_epss_csv(body: bytes, *, max_bytes: int) -> tuple[str, str | None]:
    if not body:
        raise ValidationError("EPSS CSV body is empty")
    if len(body) > max_bytes:
        raise ValidationError(f"EPSS CSV exceeded max bytes {max_bytes}")
    raw = body
    if body.startswith(b"\x1f\x8b"):
        try:
            raw = gzip.decompress(body)
        except (OSError, EOFError, zlib.error) as exc:
            raise ValidationError(f"EPSS CSV gzip decode failed: {exc}") from exc
        if len(raw) > max_bytes:
            raise ValidationError(f"EPSS CSV exceeded max bytes {max_bytes} after gunzip")
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ValidationError("EPSS CSV is not valid UTF-8") from exc
    score_date = _score_date_from_header(text)
    return text, score_date


def _score_date_from_header(text: str) -> str | None:
    for line in text.splitlines()[:5]:
        if "score_date:" not in line:
            continue
        for part in line.lstrip("#").split(","):
            part = part.strip()
            if part.startswith("score_date:"):
                value = part.split(":", 1)[1].strip()
                return value or None
    return None


def _parse_epss_csv(
    text: str,
    *,
    wanted: set[str],
    score_date_fallback: str | None,
) -> dict[str, dict[str, Any]]:
    # Skip comment header lines for DictReader.
    lines = [line for line in text.splitlines() if line and not line.startswith("#")]
    if not lines:
        raise ValidationError("EPSS CSV has no data rows")
    reader = csv.DictReader(io.StringIO("\n".join(lines)))
    if not reader.fieldnames or "cve" not in reader.fieldnames or "epss" not in reader.fieldnames:
        raise ValidationError("EPSS CSV is missing required columns")
    if "percentile" not in reader.fieldnames:
        raise ValidationError("EPSS CSV is missing the percentile column")
    matched: dict[str, dict[str, Any]] = {}
    for row in reader:
        if not isinstance(row, dict):
            continue
        raw_cve = row.get("cve")
        if not isinstance(raw_cve, str) or not raw_cve.startswith("CVE-"):
            continue
        try:
            cve_id = parse_cve_id(raw_cve)
        except ValidationError:
            continue
        if cve_id not in wanted or cve_id in matched:
            continue
        score = _parse_unit_interval(row.get("epss"), "epss")
        percentile = _parse_unit_interval(row.get("percentile"), "percentile")
        date = row.get("date") if isinstance(row.get("date"), str) and row.get("date") else score_date_fallback
        if not isinstance(date, str) or not date:
            raise ValidationError("EPSS CSV is missing score_date for a matched row")
        matched[cve_id] = {
            "score": score,
            "percentile": percentile,
            "score_date": date,
        }
        if len(matched) == len(wanted):
            break
    return matched


def _parse_unit_interval(value: object, field: str) -> float:
    if isinstance(value, str):
        try:
            value = float(value)
        except ValueError as exc:
            raise ValidationError(f"EPSS {field} is not a number") from exc
    if not isinstance(value, (int, float)) or isinstance(value, bool):
        raise ValidationError(f"EPSS {field} is not a number")
    number = float(value)
    if number < 0.0 or number > 1.0:
        raise ValidationError(f"EPSS {field} must be between 0 and 1")
    return number
