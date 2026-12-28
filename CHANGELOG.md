# Changelog

All notable changes to `detain/phlix-devtools` are documented here.
The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## Unreleased

### Changed

- CI: the phpunit matrix now covers PHP 8.5 alongside 8.3 and 8.4
  (PHP 8.5 compatibility wave, owner item 2026-12-27). No manifest or
  code change was needed: `composer.json` already requires `php ^8.3`
  with no platform pin, the lock's packages all admit 8.5, and the
  suite (54 tests / 106 assertions), PHPStan level 9 and PHPCS were
  verified green on 8.3.38 and 8.5.14. Gate evidence: the wave run's logs
  are at `/tmp/px-85-phlix-devtools/{tests83,tests85,stan83,stan85,cs83,cs85}.log`
  (tip `6f1fc55`, 2026-12-27 20:09), mirrored — with an independent cure
  re-run — into the workspace at `.px-gate-logs/` (untracked `*.log` by
  family convention; see its README for provenance).

### Fixed

- `AuditGateScanner::functionBody()` now counts braces at TOKEN level,
  matching the trakt reference design point ("braces inside comments or
  strings cannot shift the slice"): an unpaired brace inside a string
  literal previously skewed the depth walk and could mis-slice or throw.
  All 88 bodies over the estate `security-audit-check.php` corpus render
  unchanged; a synthetic unpaired-literal regression test pins the fix.
- `UnusedImportScanner::scanTree()` docblock no longer over-promises
  loose top-level coverage — roots are directories only, and consumers'
  guard tests must keep their local root-glob arm. Behavior unchanged;
  pinned by a new test.

### Changed

- README "Versioning": truth-cure — `master` is published on GitHub
  while no tag exists, so the old "LOCAL ONLY" sentence contradicted
  reality; the tag-pinning law and the pre-tag audit-gate + floors duty
  are now stated explicitly. (Whether the remote stays is an owner
  decision; no remote was touched by this pass.)

## 0.1.0-scaffold — 2026-11-19

### Added

- `Phlix\Devtools\UnusedImportScanner` — depth-zero `use`-import walk
  extracted per dupe-scan finding H-06 from the estate `UnusedImportGuardTest`
  family (phlix-server / phlix-hub). Conservative R5 rule (docblock-only
  references count as used) and the S345 fail-fast on empty trees
  ("scanner wired to a tree with no .php files") are ported with the
  algorithm; guarded roots and file-count floors stay per-repo.
- `Phlix\Devtools\StaticAnalysisScopeScanner` — comment-stripped YAML
  walkers (`stripYamlComments`, `jobSlice`, `runLines`, `stepRunBodies`) and
  phpstan/psalm XML scope readers (`xmlBlock`, `xmlDirectoryNames`,
  `xmlFileNames`) extracted from `StaticAnalysisScopeTest` and the S440
  `SecurityAuditCheckTest` workflow-pin helpers. Pure data returns; the
  `count === 1` / equality teeth stay local.
- `Phlix\Devtools\AuditGateScanner` — the S440 security-audit-check verdict
  engine (whole-lock scope labels, S246 require-dev-blocks policy, advisory
  floors as nullable parameters so the floored plugin/theme shape and the
  floorless server/hub shape share one code path, abandoned/ignored
  advisory-only arms, cannot-measure throws) plus the token walkers
  (`functionBody`, `countStringLiteralsEqualTo`) the guard tests use for the
  H1/H2 spawn-site laws. Family wording is carried verbatim.
- Unit suite pinning scanner behavior (including a self-scan: this
  package's own `src/` under its own unused-import walk).
- `composer.json` (no `version` field per estate law), `phpunit.xml.dist`,
  `phpstan.neon.dist` (level 9 over `src/`), `phpcs.xml.dist` (PSR-12, no
  sniff exclusions), `.github/workflows/ci.yml` (structural copy of the
  estate gate shapes on ubuntu-26.04 with the canonical SHA-pinned
  `checkout@d23441a4` / `setup-php@4424c9aa`), `LICENSE` (MIT),
  `README.md` (adoption plan for each consumer guard test).

### Notes

- `PathReposScanner` is deliberately **not** scaffolded: the path-repos
  guard-test family does not exist in the Phlix estate (zero hits across
  phlix-server/phlix-hub `scripts/` and `tests/` for
  `path-repos`/`PathRepos`/`check-path-repos`; the family lives in
  candy-code). Evidence recorded in README and the H-06 execution report.
- Scaffold only: no estate repository consumes this package yet, and no
  other repository's files, scripts, or CI were touched during extraction.
