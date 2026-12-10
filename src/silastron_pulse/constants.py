"""Pinned source contracts, parser versions, and resource limits."""

from __future__ import annotations

PACKAGE_VERSION = "1.0.0"
SNAPSHOT_SCHEMA_VERSION = "1.0.0"
MANIFEST_SCHEMA_VERSION = "1.0.0"
PREVIEW_SCHEMA_VERSION = "1.0.0"
CATALOG_INDEX_SCHEMA_VERSION = "1.0.0"
CVE_DETAIL_SCHEMA_VERSION = "1.0.0"

KEV_PARSER_VERSION = "1.0.0"
CVE_PARSER_VERSION = "1.0.0"
EPSS_PARSER_VERSION = "1.0.0"
NVD_PARSER_VERSION = "1.0.0"

USER_AGENT = (
    "SilastronSecurityPulse/1.0 "
    "(+https://github.com/Mehrn0ush/silastron-security-pulse)"
)

# Official CISA KEV JSON feed and schema, verified 2026-10-21 from
# https://www.cisa.gov/resources-tools/resources/kev-catalog
KEV_JSON_URL = (
    "https://www.cisa.gov/sites/default/files/feeds/"
    "known_exploited_vulnerabilities.json"
)
KEV_SCHEMA_URL = (
    "https://www.cisa.gov/sites/default/files/feeds/"
    "known_exploited_vulnerabilities_schema.json"
)
KEV_CATALOG_PAGE_URL = "https://www.cisa.gov/known-exploited-vulnerabilities-catalog"
KEV_LICENSE_URL = "https://www.cisa.gov/sites/default/files/licenses/kev/license.txt"
KEV_LICENSE_ID = "CC0-1.0"

# Official CVE List V5, verified 2026-10-21 from
# https://github.com/CVEProject/cvelistV5
CVE_LIST_V5_RAW_BASE = (
    "https://raw.githubusercontent.com/CVEProject/cvelistV5/main/"
)
CVE_LIST_V5_BLOB_BASE = (
    "https://github.com/CVEProject/cvelistV5/blob/main/"
)
CVE_DELTA_JSON_URL = (
    "https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/delta.json"
)
CVE_DELTA_LOG_URL = (
    "https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/deltaLog.json"
)
PULSE_STATE_BRANCH = "pulse-state"
CVE_RECORD_PAGE_TEMPLATE = "https://www.cve.org/CVERecord?id={cve_id}"
CVE_TERMS_OF_USE_URL = "https://www.cve.org/Legal/TermsOfUse"
CVE_SCHEMA_DOCS_URL = "https://github.com/CVEProject/cve-schema"

# Official NVD CVE API 2.0. Optional enrichment; never a KEV publication dependency.
NVD_CVE_API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
NVD_HOME_URL = "https://nvd.nist.gov/"
NVD_API_DOCS_URL = "https://nvd.nist.gov/developers/vulnerabilities"
NVD_USAGE_URL = "https://nvd.nist.gov/general/news/api-20-announcements"

# FIRST EPSS — republished under the written determination in
# docs/licenses/first-epss-permission.md.
EPSS_HOME_URL = "https://www.first.org/epss"
EPSS_DATA_URL = "https://www.first.org/epss/data"
EPSS_API_URL = "https://api.first.org/data/v1/epss"
EPSS_CSV_URL = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz"
EPSS_FAQ_URL = "https://www.first.org/epss/faq"
# FIRST removed the #Usage-Agreement fragment. Current terms/attribution live on the FAQ.
EPSS_USAGE_AGREEMENT_URL = EPSS_FAQ_URL

ALLOWED_HTTPS_HOSTS = frozenset(
    {
        "www.cisa.gov",
        "cisa.gov",
        "www.cve.org",
        "cve.org",
        "github.com",
        "raw.githubusercontent.com",
        "www.first.org",
        "api.first.org",
        "epss.empiricalsecurity.com",
        "services.nvd.nist.gov",
        "nvd.nist.gov",
    }
)

AUTHORITATIVE_LINK_HOSTS = frozenset(
    {
        "www.cisa.gov",
        "cisa.gov",
        "www.cve.org",
        "cve.org",
        "github.com",
        "www.first.org",
        "nvd.nist.gov",
    }
)

DEFAULT_LIMITS = {
    "http_timeout_seconds": 30,
    "connect_timeout_seconds": 10,
    "max_redirects": 3,
    "max_kev_bytes": 15_000_000,
    "max_snapshot_bytes": 100_000_000,
    "max_delta_bytes": 100_000_000,
    "max_cve_bytes": 3_000_000,
    "max_epss_bytes": 40_000_000,
    "max_json_depth": 32,
    "max_kev_records": 3000,
    "max_cve_enrichments": 3000,
    "max_string_chars": 4000,
    "max_description_chars": 8000,
    "max_products": 200,
    "max_versions_per_product": 200,
    "max_preview_changes": 50,
    "max_preview_recent": 25,
    "cve_workers": 2,
    "cve_min_interval_ms": 50,
    "http_max_attempts": 3,
    "http_backoff_seconds": 1,
    "stale_after_hours": 36,
    "max_cwes": 16,
    "max_cve_failures_ratio": 0.05,
    "max_cve_failures_absolute": 25,
    "max_nvd_bytes": 2_000_000,
    "nvd_min_interval_ms": 0,
    "nvd_ok_ttl_hours": 168,
    "nvd_retry_ttl_hours": 12,
    "nvd_max_fetches_per_run": 120,
    "nvd_max_duration_seconds": 1500,
}

CVE_ID_PATTERN = r"^CVE-[0-9]{4}-[0-9]{4,}$"
CWE_ID_PATTERN = r"^CWE-[0-9]+$"

MITRE_CVE_ATTRIBUTION = (
    "CVE is a registered trademark and the CVE List is copyright "
    "The MITRE Corporation. Use of CVE and the CVE List is subject to the "
    "CVE Program Terms of Use at https://www.cve.org/Legal/TermsOfUse. "
    "Any copy of CVE data must reproduce MITRE's copyright designation and "
    "that license."
)

CISA_KEV_ATTRIBUTION = (
    "The CISA Known Exploited Vulnerabilities catalog is dedicated to the "
    "public domain under CC0 1.0. Use does not authorize use of the CISA "
    "logo or DHS seal and is not an endorsement by CISA or DHS. "
    "See https://www.cisa.gov/sites/default/files/licenses/kev/license.txt"
)

NVD_ATTRIBUTION = (
    "This product uses the NVD API but is not endorsed or certified by the "
    "NVD. NVD data is provided as-is. See https://nvd.nist.gov/ and "
    f"{NVD_API_DOCS_URL}."
)

EPSS_ATTRIBUTION = (
    "EPSS scores and percentiles are republished from FIRST / Empirical "
    f"Security (source: {EPSS_HOME_URL}; data: {EPSS_DATA_URL}; FAQ: "
    f"{EPSS_FAQ_URL}). The EPSS score is the estimated probability that "
    "exploitation activity will be observed in the next 30 days. The EPSS "
    "percentile is the share of scored CVEs at or below this score. These "
    "are FIRST EPSS values, not Silastron scores. This product is not "
    "endorsed by FIRST or Empirical Security. Written permission for this "
    "republication is recorded in docs/licenses/first-epss-permission.md. "
    "Jacobs et al., Exploit Prediction Scoring System, DTRAP 2(3), 2021."
)
