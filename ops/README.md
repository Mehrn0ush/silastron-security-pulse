Operational enablement files are not stored in git.

Read-only production verification (does not dispatch or write):

```
PYTHONPATH=src python3 -m silastron_pulse verify-operations
```

If GitHub authentication is unavailable, run the printed `owner_commands`
locally. Do not dispatch Collect, Publish, or Deploy as part of that check.

EPSS score and percentile republication is enabled under the written
determination in `docs/licenses/first-epss-permission.md`
(`REDISTRIBUTION_CLEARED = True`). Keep score and percentile separate, credit
https://www.first.org/epss, and do not claim FIRST or Empirical Security
endorsement.
