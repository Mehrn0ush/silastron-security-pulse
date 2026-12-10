# FIRST EPSS written permission

Date recorded: 2026-12-10

Source: written email from Jay Jacobs (FIRST / Empirical Security) to the
Silastron Security Pulse maintainer, confirming that:

- Showing EPSS scores and percentiles on the public site is permitted.
- Including EPSS scores and percentiles in downloadable JSON snapshots is
  permitted.
- Keeping historical snapshots for reproducibility and change tracking is
  permitted.
- Keeping EPSS probability, KEV confirmation, and CVSS severity as separate
  signals is the preferred presentation.
- Until FIRST publishes clearer licensing terms, this email is the written
  permission for the uses above. A later page change does not revoke the
  permission described in the email.

Requests that this project must honor:

1. Do not relabel EPSS scores or percentiles as Silastron scores.
2. Keep the EPSS score (chance of exploitation activity being observed in the
   next 30 days) and the EPSS percentile (share of scored CVEs at or below
   this one) clearly separate.
3. Do not suggest FIRST or Empirical Security endorses the dashboard.
4. Credit EPSS as the source with https://www.first.org/epss.
5. If a derived score is ever built on top of EPSS and sold or distributed,
   note that EPSS is an input and link https://www.first.org/epss.

This determination is what clears `REDISTRIBUTION_CLEARED` in
`src/silastron_pulse/adapters/epss.py`. Enablement still requires a reviewed
code change; it is not controlled by an environment variable.

Related public terms: https://www.first.org/epss/faq and
https://www.first.org/epss/data.
