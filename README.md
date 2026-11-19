# detain/phlix-devtools

Scanner core for the Phlix estate's CI guard-test family — the static-analysis
and audit-gate **algorithms** extracted out of duplicated guard tests per
dupe-scan finding **H-06** (register: `/tmp/opencode/dupe-scan-1119/H-tests.md`).

This is a dev-only library: repositories add it under `require-dev` so their
**tests** and **guard scripts** consume shared scanners. Nothing ships it to
production autoload. Per H-06 the split is deliberate:

- the **algorithms** live here (token walkers, YAML/XML scope readers, the
  composer-audit verdict engine);
- the **teeth stay local** — each repository keeps its own floor values,
  guarded-root lists, and exact expectation pins, because a floor is a
  measurement *of that repository* and a shared default would be wrong for
  every consumer at once.

## Scanners

| Class | Extracted from | What it does |
|---|---|---|
| `Phlix\Devtools\UnusedImportScanner` | `phlix-server`/`phlix-hub` `tests/Unit/Support/UnusedImportGuardTest.php` | Depth-zero `use`-import walk: parse names (aliases, groups, `function`/`const` imports), mask import spans, detect usage in code **and** comments (ruling R5: a docblock-only reference counts as used — conservative by law), emit guard-formatted `relpath:line  use ...;` rows. `phpFiles()` keeps the S345 fail-fast: a tree with no `.php` files throws — an empty scan must never advertise "clean". |
| `Phlix\Devtools\StaticAnalysisScopeScanner` | `phlix-server` `tests/Unit/Support/StaticAnalysisScopeTest.php` + the S440 `SecurityAuditCheckTest` workflow-pin helpers | Comment-stripped YAML walking (`stripYamlComments`, `jobSlice`, `runLines`, `stepRunBodies`) and phpstan/psalm XML scope reading (`xmlBlock`, `xmlDirectoryNames`, `xmlFileNames`). Returns data; assertions (exactly-one, equality to the bare command) remain per-repo. |
| `Phlix\Devtools\AuditGateScanner` | `scripts/security-audit-check.php` (S440 family, ~19 byte/token-identical copies) + its guard test's token walkers | The whole-lock audit verdict engine: payload/lock parsing (`decodePayload`, `corpusFromLockJson`, `normaliseAdvisoryMap`), scope labelling, the S246 policy (require-dev advisories block), corpus floors **as parameters** (plugins/themes pin 28/24 from their own locks; server/hub pass `null` — both shapes are one code path), and the spawn-site scalpel (`functionBody`, `countStringLiteralsEqualTo`) the guard tests use for the H1 (single bare `run:` line, equality — kills `\|\| true`) and H2 (payload spawn must pass `AUDIT_ARGUMENTS`; comments/prose cannot satisfy it) laws. |

## Adoption plan

Which estate guard tests consume which scanner once repositories opt in
(each adoption is a per-repo lane; none has run yet — this package is the
scaffold):

| Consumer | Consumes | Stays local in the repo |
|---|---|---|
| `phlix-server` / `phlix-hub` `UnusedImportGuardTest` | `UnusedImportScanner::scanTree/scanSource` | guarded roots, the `> 1000` files floor, planted-regression rows |
| `phlix-server` `StaticAnalysisScopeTest` | `StaticAnalysisScopeScanner` run/XML walkers | the workflow/config text pins, `count === 1` asserts |
| ~19 repos `scripts/security-audit-check.php` (S440 family) | `AuditGateScanner::evaluate` + parsers | the script's IO/annotation layer, `MIN_AUDITED_*` values, composer-probe exit handling |
| ~19 repos `tests/Unit/SecurityAuditCheckTest.php` | `AuditGateScanner::functionBody / countStringLiteralsEqualTo`, `StaticAnalysisScopeScanner::jobSlice/runLines` | floor const pins, exact flag-list pins, H1 equality law |

`PathReposScanner` is **deliberately absent**: dupe-scan H-06 named it
provisionally ("if the family exists"), and the census it was scoped against
found zero path-repos guard tests in the Phlix estate (grep for
`path-repos`/`PathRepos`/`check-path-repos` across `phlix-server` and
`phlix-hub` `scripts/` + `tests/`: zero hits; the family lives in the
candy-code estate, which is not this package's consumer set). The closest
Phlix item, hub's `scripts/assert-cross-repo-hub-paths.php`, is a single-shot
assertion, not a duplicated family — nothing to centralize. If that changes,
the class goes here, not in another repo's script.

## Usage

```php
use Phlix\Devtools\UnusedImportScanner;

$result = UnusedImportScanner::scanTree([$repoRoot . '/src'], $repoRoot);
if ($result['rows'] !== []) {
    self::fail(implode("\n", $result['rows']));
}
```

```php
use Phlix\Devtools\AuditGateScanner;

$verdict = AuditGateScanner::evaluate($payload, $corpus, 28, 24);
// $verdict: passed / exit / errors[] / notices[] / warnings[] — the script
// layer renders ::error::/::warning::/::notice:: annotations from it.
```

## Versioning

Consumers pin **tags** (`github:detain/phlix-devtools#v0.x.y` / packagist),
never `dev-master` — the estate law that keeps a guard library's behavior
frozen per repository until a deliberate re-pin. As of 2026-11-19 the
repository's `master` is published on GitHub but **no tag exists yet**:
until the first tag, nothing in the estate may require this package (the
rewire wave is gated on it). `master` is expected to move — pinning it
would be the `dev-master` drift this law exists to prevent. Before the
first tag: this package should carry its own `scripts/security-audit-check.php`
gate + measured floors (S246 lineage — it ships a committed lock whose
require-dev is the php_codesniffer family).

## Gates

- `composer validate --strict --no-check-publish`
- `vendor/bin/phpunit` — pure-logic unit suite (`tests/Unit`), plus a
  self-scan: the package's own `src/` must come back clean under its own
  unused-import scanner.
- `vendor/bin/phpcs` — PSR-12 over `src/` and `tests/`, no sniff exclusions.
- `vendor/bin/phpstan analyse` — level 9 over `src/`.
