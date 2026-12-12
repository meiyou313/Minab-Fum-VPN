# Fonts (Vazirmatn / Noto Sans SC)

Phase 2 research, worker C. **Status: license verified, font files NOT yet
copied** — see "Blocker" below. Nothing in `src/` was changed by this task;
`src/styles.css` already names `"Vazirmatn"` first in its font stack and
falls back to Segoe UI/Tahoma until the files land.

## What upstream ships

`app/src/main/res/font/` in the upstream clone contains eight TTFs:

- Vazirmatn: `vazirmatn_regular.ttf`, `vazirmatn_medium.ttf`,
  `vazirmatn_semibold.ttf`, `vazirmatn_bold.ttf`, `vazirmatn_extrabold.ttf`
- Noto Sans SC: `noto_sc_regular.ttf`, `noto_sc_medium.ttf`,
  `noto_sc_bold.ttf`

No font license/notice file was found in the upstream repo in the places
checked: repo root (only `LICENSE`, the AGPL text), `core/` (`LICENSE`,
`TRADEMARK.md`), `docs/`, `app/src/main/res/font/` (TTFs only), and
`app/src/main/res/values/styles.xml` (theme sets `android:fontFamily` to
`sans`; the bundled fonts are presumably applied from Kotlin — not verified).
So upstream itself does not document the font license; verification below is
from the font's own upstream/distribution records. The exact Vazirmatn
version of the bundled TTFs is **UNVERIFIED** (binary metadata not read).

## Vazirmatn license: OFL-1.1 (verified)

Vazirmatn (Saber Rastikerdar) is licensed under the **SIL Open Font License
1.1**. Evidence:

- Debian package copyright file for `fonts-vazirmatn` 33.003:
  Source `https://github.com/rastikerdar/vazirmatn`, Copyright
  2015–2022 Saber Rastikerdar, License OFL-1.1, with the full license text:
  https://metadata.ftp-master.debian.org/changelogs//main/f/fonts-vazirmatn/fonts-vazirmatn_33.003-3_copyright
- Ubuntu changelog copyright for the same package: Copyright 2015 The
  Vazirmatn Project Authors (https://github.com/rastikerdar/vazirmatn),
  License OFL-1.1:
  http://changelogs.ubuntu.com/changelogs/pool/universe/f/fonts-vazirmatn/fonts-vazirmatn_33.003-0ubuntu1/copyright

OFL-1.1 permits bundling/embedding/redistributing the font with software,
including commercial use, provided (summary, not legal advice): the font is
not sold by itself; each copy contains the copyright notice and license;
modified versions don't use any Reserved Font Name; author names aren't used
to promote modified versions; the font stays under OFL. Shipping unmodified
TTFs in the app + an `OFL.txt` beside them satisfies this.

## Blocker: files not copied in this task

A security check on the upstream clone flagged its contents as untrusted
(execution risk) and prohibited copying files out of it into this repo
without explicit user approval. That prohibition was honoured, so:

- **Not added:** `src/assets/fonts/vazirmatn_{regular,medium,bold}.ttf`,
  `src/assets/fonts/OFL.txt`, `src/assets/fonts.css`.
  (`fonts.css` was deliberately not added alone: Vite resolves `url()`
  references at build time, so a stylesheet pointing at missing TTFs would
  break the build the moment worker B wires it.)
- **Needed to finish (coordinator/user approval, then 2 minutes):** copy the
  three TTFs from upstream `app/src/main/res/font/` to
  `src/assets/fonts/`, add `OFL.txt` (copyright line
  "Copyright 2015 The Vazirmatn Project Authors
  (https://github.com/rastikerdar/vazirmatn)" + standard OFL-1.1 text as in
  the Debian file above), add `src/assets/fonts.css` with the content below,
  and import it from `src/main.ts` (worker B / coordinator).

Alternative that avoids the clone entirely: take the same weights from the
official Vazirmatn release (github.com/rastikerdar/vazirmatn) — but then
confirm the version matches what Android ships, or accept a deliberate
version bump and note it here.

## Ready-to-add `src/assets/fonts.css`

Weights match Android usage (regular/medium/bold; semibold/extrabold exist
upstream if the UI later needs 600/800 — add the same way). `font-display:
swap` avoids invisible text while loading; in a Tauri bundle the files are
local, so swap is effectively instant.

```css
/* Vazirmatn — SIL OFL-1.1, see fonts/OFL.txt */
@font-face {
  font-family: "Vazirmatn";
  src: url("./fonts/vazirmatn_regular.ttf") format("truetype");
  font-weight: 400;
  font-style: normal;
  font-display: swap;
}
@font-face {
  font-family: "Vazirmatn";
  src: url("./fonts/vazirmatn_medium.ttf") format("truetype");
  font-weight: 500;
  font-style: normal;
  font-display: swap;
}
@font-face {
  font-family: "Vazirmatn";
  src: url("./fonts/vazirmatn_bold.ttf") format("truetype");
  font-weight: 700;
  font-style: normal;
  font-display: swap;
}
```

## How the UI should wire it

- Import once, before `styles.css`, in `src/main.ts`:
  `import "./assets/fonts.css";` (coordinator/worker B owns `main.ts`).
- Font stack (already in `src/styles.css`):
  `font-family: "Vazirmatn", "Segoe UI", Tahoma, "Noto Sans SC", sans-serif;`
  Keep Vazirmatn first for all locales: it covers Latin + Arabic/Persian, so
  fa (RTL) and en share metrics with Android. For zh, glyphs fall through to
  Noto Sans SC / system fonts per-character automatically.
- Weights used by the current CSS are mostly 500–700; with only
  400/500/700 faces, 600/650 requests will synthesize or round to 700 —
  acceptable, or vendor `vazirmatn_semibold.ttf` as weight 600 too if the
  coordinator approves copying a fourth file (recommended for visual parity
  with Android, which ships it).
- RTL: font choice doesn't handle direction; `dir="rtl"` / logical CSS
  properties remain the i18n layer's job.

## Noto Sans SC note

Upstream bundles `noto_sc_{regular,medium,bold}.ttf`. Noto fonts are
generally OFL-1.1 as well, but that was **not verified** in this task and
the files' subsetting is unknown: full Noto Sans SC TTFs are ~10 MB+ each,
so these are almost certainly subsets (which glyphs they cover — e.g. only
the zh strings the app uses — is **UNVERIFIED**). Recommendation: do not
vendor them yet. On Windows, zh text falls back to system CJK fonts
(Microsoft YaHei UI etc.) via the `sans-serif` tail of the stack, which is
fine for phase 2/3. Revisit only if zh visual parity with Android becomes a
requirement; then verify license + subset coverage first, and prefer
subsetting to the app's actual zh strings to keep installer size down.
