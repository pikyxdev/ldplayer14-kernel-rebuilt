# 09 — The Honest Complete-Source Path: GPL Request

The rebuild in this repository is functional and protocol/symbol-faithful, but **not bit-faithful** (different compiler, newer stable level — see the deviations in `docs/05` §4 and `docs/06` §3). The only path to a bit-faithful rebuild is LDPlayer's own tree — and there is a legal instrument for exactly that: **GPL-2.0 §3**.

## Why the licenses are favorable

- The **Linux kernel is GPLv2**.
- The **vendored KernelSU kernel-side code is GPLv2** (upstream `kernel/LICENSE` is the full GPL-2.0 text; the module declares `MODULE_LICENSE("GPL")`).
- LDPlayer ships the combined binary inside its distributed product (ldmnq.com / ldplayer.net, including outside China).

GPL-2.0 Section 3 requires a distributor to either (a) accompany the product with the complete corresponding machine-readable source, or (b) provide a written offer, valid for at least three years, to give any third party that source for no more than the cost of distribution. **No source offer has been identified alongside the product distribution** (no source tree is linked from ldmnq.com or the help portal; the KernelSU attribution points users only to the upstream manager APK).

## The distributor

**Shanghai Changzhi Network Technology Co., Ltd.** (上海畅指网络科技有限公司) — the LDPlayer developer (founded 2016, USCC 91310114MA1GT9FP6N):

- Address: Room 1211, Building 1, No. 655 Yinxiang Road, Jiading District, Shanghai (上海市嘉定区银翔路655号1幢12层1211室)
- Tel: 020-87578889
- Email: ldmnqprivacy@changzhi.top (via the ldmnq.com and help.ldmnq.com support channels)

(Note: the developer is Changzhi 畅指 — earlier analysis rounds misidentified it as "Xuanzhi" 宣智; corrected after checking ldmnq.com/about.html and the qcc.com registry entry.)

## The request

The ready-to-send bilingual letter is [gpl/gpl_request_letter.txt](../gpl/gpl_request_letter.txt). It:

1. identifies the exact firmware (banner string, build date, instance `leidian20`);
2. enumerates the requested source components **by the symbol-verified inventory** from `docs/02`/`docs/05` — `drivers/kernelsu/` in full, the kcfg subsystem, the `ld_*` hooks, `g_whitelist`, the `.config`/defconfig fragments, build scripts, patch series, and toolchain versions (Android Clang 17.0.2, 10087095-based);
3. cites GPL-2.0 §3 and asks for written confirmation of the delivery channel (download URL / Git repository / media — the customary forms for software interchange);
4. includes a Chinese summary (中文要点) per the addressee's market.

Before sending: fill in the sender identity fields (name / affiliation / contact) at the bottom of the letter.

## Why specificity matters

Asking as a named end user with **precise component identifiers** — banner string, symbol inventory, vendored path — rather than a generic demand is what gets a buildable tree instead of a deflection. If Changzhi complies, `docs/05`–`docs/07` collapse into "build their tree with their config", which is the only path to a bit-faithful rebuild of the shipped `5.15.178+` clang-17 PGO/LTO kernel (including the pieces unrecoverable from the binary: the exact `.config`, the vendored tree's source text, and their patch series in source form — see the honest-ceiling discussion in `docs/02`).
