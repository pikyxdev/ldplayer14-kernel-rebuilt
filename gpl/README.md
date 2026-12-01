# gpl — the GPL-2.0 §3 source request

[`gpl_request_letter.txt`](gpl_request_letter.txt) is the ready-to-send bilingual (English + Chinese summary) written request for the **complete corresponding source code** of the LDPlayer 14 kernel under GPL-2.0 Section 3. Why this path exists and what it would change: see [docs/09](../docs/09-gpl-request.md).

## Before sending

1. Fill in the sender identity fields at the bottom of the letter (name / affiliation / contact — marked 请填写).
2. Verify the addressee details are still current (they cite ldmnq.com's published compliance contact as of 2026-12).
3. Send via the support channels (ldmnq.com / help.ldmnq.com) **and** the listed email, so there is a timestamped written trail.

## What is requested (summary)

The complete source for the `5.15.178+` kernel shipped in the leidian20 instance images — specifically `drivers/kernelsu/` in full (the vendored KernelSU v3.3.1 fork, banner `32680-5`), the kcfg subsystem, the `ld_*` hooks, `g_whitelist`, plus the exact `.config`, build scripts, patch series and toolchain versions — each identified by the symbol-verified inventory from this repo's docs, which is what makes the request specific enough to be actionable rather than deflected.
