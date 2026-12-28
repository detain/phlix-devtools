# PHP 8.5 wave gate logs — workspace mirror

The php85-upgrade wave (owner ruling 2026-12-27) left this repo's gate logs
under `/tmp/px-85-phlix-devtools/` and rested the 8.5-green claim on them —
but the review panel's tool grant (Read/Grep/Glob + git read commands + `ls`)
is workspace-confined and cannot open files under `/tmp`, so the "verified
green on 8.3.38 and 8.5.14" claim in commit `6f1fc55` and the CHANGELOG was
unverifiable from the repo (diff_skeptic finding, twin of PM85-1 / PM85-R1-01
in phlix-plugin-phantom-mint-theme). This directory is the repo-side cure: a
mirror of those logs inside the workspace so the panel can verify both claims
directly.

The mirrored `.log` files are deliberately **not committed** — the `*.log`
rule added to `.gitignore` by this cure (matching the family convention at
`phlix-plugin-phantom-mint-theme/.gitignore:29-33` and
`phlix-plugin-spectral-dusk-theme/.gitignore:34`) keeps them out of git, so
the tree stays clean. Only this README is tracked. Canonical copies remain in
place at `/tmp/px-85-phlix-devtools/` (wave run) and
`/tmp/px-85-cure-phlix-devtools/` (cure re-run).

## Contents

| File(s) | Provenance |
| --- | --- |
| `tests8{3,5}.log`, `stan8{3,5}.log`, `cs8{3,5}.log` | Upgrade-lane gate run of 2026-12-27 20:09 at tip `6f1fc55` (the wave's original evidence, names as landed in `/tmp`). |
| `cure-*.log` | Cure-lane re-run of the full battery on both legs, 2026-12-27 ~20:15–20:16, at the same clean tip `6f1fc55` — PHPUnit, PHPStan, PHPCS — reproduces the wave results independently. |

Both runs are green on both runtimes: PHPUnit 12.5.50 **54 tests / 106
assertions, OK** on PHP 8.3.38 and on PHP 8.5.14, zero deprecations or
warnings; PHPStan (level 9 over `src/` per `phpstan.neon.dist`) `[OK] No
errors` on both; PHPCS (PSR-12 over `src/` + `tests/` per `phpcs.xml.dist`)
exit 0 on both — its output is the timing line only, i.e. zero violations.

Note on log-size asymmetry: the phpstan 8.3 logs (573 B) are larger than
their 8.5 twins (166 B) solely because they carry an environment-only
`phpstan_turbo` extension-version NOTE — the accelerator stays inactive on
that runtime and analysis is unaffected — above the same `[OK] No errors`
both legs print. Size difference is not an error difference.

## Refreshing

After any future wave/cure gate run:

    cp /tmp/px-85-phlix-devtools/{tests83,tests85,stan83,stan85,cs83,cs85}.log .px-gate-logs/
    cp /tmp/px-85-cure-phlix-devtools/cure-*.log .px-gate-logs/
