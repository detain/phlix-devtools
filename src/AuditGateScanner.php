<?php

/**
 * Phlix devtools component: AuditGateScanner.
 *
 * @copyright 2026 Joe Huss <detain@interserver.net>
 * @license   MIT
 *
 * The engine behind the estate's security-audit gate, extracted per
 * dupe-scan finding H-06. Two script variants exist on purpose:
 *
 *  - the S440 FAMILY variant (phlix-plugin-trakt/scripts/security-audit-check.php
 *    and ~18 byte/token-identical siblings): whole-lock scope labels,
 *    abandoned-as-advisory, and corpus FLOORS;
 *  - the SERVER/HUB variant (phlix-server/scripts/security-audit-check.php,
 *    mirrored by phlix-hub): the same verdict policy WITHOUT floors.
 *
 * This class is the single home for the shared core. The floor VALUES are
 * measurements, not constants: 28 total / 24 require-dev were derived
 * from one repository family's real lock, and pinning them in the library
 * would smuggle one repo's measurement into every consumer's gate. Each
 * repository keeps its own MIN_AUDITED_* consts and its SecurityAuditCheckTest
 * pin of them; evaluate() accepts nullable floors so the floorless
 * server/hub shape and the floored plugin/theme shape are the same code.
 *
 * Verdict policy (the whole point of S246, ported unchanged): a security
 * advisory in ANY scope — require, require-dev, even "not in lock" — is
 * BLOCKING. The toolchain runs on the machines holding deploy
 * credentials, so "it does not ship" is not "it cannot hurt you".
 * Abandonment is advisory-only ON PURPOSE: blocking on transitive decay
 * makes every pull request red for a reason nobody can act on, and a gate
 * that is red for unrelated reasons gets switched off — which is how
 * blind gates come to exist in the first place.
 *
 * Cannot-measure always fails: unreadable lock, unparseable payload, a
 * missing "advisories" key, unreachable advisory repositories, an empty
 * or truncated corpus. None of these may present as a clean run; they
 * throw, because a value-returning API would let a careless caller
 * mistake "no findings" for "no measurement".
 */

declare(strict_types=1);

namespace Phlix\Devtools;

use JsonException;
use RuntimeException;

/**
 * Pure audit-payload parsing, corpus analysis, verdict assembly, and the
 * token walkers the S440 guard tests use to pin their own script's
 * spawn-site laws. No IO, no exit, no globals.
 */
final class AuditGateScanner
{
    /**
     * `composer audit` arrived in Composer 2.4. Older binaries must fail
     * loudly at the probe, never degrade into a conditional that skips
     * when the tool is absent — that is how a sibling repo's audit step
     * spent its entire life green having run nothing.
     */
    public const MIN_COMPOSER_VERSION = '2.4.0';

    /**
     * The one command line the gate may run. Kept as a constant so the
     * family's scripts can build their spawn from here and the guard
     * tests can pin equality against the same source of truth.
     *
     * @var list<string>
     */
    public const AUDIT_ARGUMENTS = ['audit', '--locked', '--format=json', '--no-interaction'];

    /**
     * Read a string field out of a decoded JSON structure, or fall back.
     *
     * Every payload this engine reads is `mixed` all the way down, so the
     * narrowing is centralised here rather than repeated as
     * `is_string($x['k'] ?? null)` ternaries that re-read the offset.
     *
     * @param array<array-key, mixed> $data
     */
    public static function stringField(array $data, string $key, string $default = ''): string
    {
        return is_string($data[$key] ?? null) ? (string) $data[$key] : $default;
    }

    /**
     * Render an arbitrary decoded value as something printable.
     */
    public static function stringify(mixed $value): string
    {
        if (is_string($value)) {
            return $value;
        }

        if (is_scalar($value)) {
            return (string) $value;
        }

        $encoded = json_encode($value);

        return is_string($encoded) ? $encoded : '<unprintable>';
    }

    /**
     * Coerce a decoded JSON value to a list of printable strings.
     *
     * @return list<string>
     */
    public static function toStringList(mixed $value): array
    {
        if (!is_array($value)) {
            return [];
        }

        return array_values(array_map(self::stringify(...), $value));
    }

    /**
     * Coerce a decoded JSON object to a string => string map.
     *
     * @return array<string, string>
     */
    public static function toStringMap(mixed $value): array
    {
        if (!is_array($value)) {
            return [];
        }

        $map = [];

        foreach (array_keys($value) as $key) {
            $map[(string) $key] = self::stringify($value[$key]);
        }

        return $map;
    }

    /**
     * Reduce a composer.lock section to a name => version map.
     *
     * @return array<string, string>
     */
    public static function collectPackages(mixed $section): array
    {
        if (!is_array($section)) {
            return [];
        }

        $packages = [];

        foreach (array_filter($section, 'is_array') as $package) {
            $name = self::stringField($package, 'name');

            if ($name === '') {
                continue;
            }

            $packages[$name] = self::stringField($package, 'version', 'unknown');
        }

        return $packages;
    }

    /**
     * Parse the audited corpus out of committed composer.lock JSON.
     *
     * `composer audit --locked` audits exactly `packages` + `packages-dev`,
     * so this is the set any verdict below is a statement about. An
     * unreadable lock is a FAILED audit, not an empty one — the throw
     * carries the family's exact words (the IO layer that read the file
     * composes the path into its own error text; see the script ports).
     *
     * @return array{runtime: array<string, string>, dev: array<string, string>}
     *
     * @throws RuntimeException on empty input, unparseable JSON, or a
     *                          missing "packages" key
     */
    public static function corpusFromLockJson(string $raw, string $origin = 'composer.lock'): array
    {
        if (trim($raw) === '') {
            throw new RuntimeException(sprintf('%s is empty.', $origin));
        }

        try {
            /** @var mixed $decoded */
            $decoded = json_decode($raw, true, 512, JSON_THROW_ON_ERROR);
        } catch (JsonException $e) {
            throw new RuntimeException(sprintf(
                "%s is not parseable JSON.\njson_decode: %s",
                $origin,
                $e->getMessage()
            ));
        }

        if (!is_array($decoded) || !array_key_exists('packages', $decoded)) {
            throw new RuntimeException(sprintf(
                "%s has no \"packages\" key — this is not a composer lock.\n"
                . 'Failing rather than assuming an empty corpus.',
                $origin
            ));
        }

        /** @var array<string, mixed> $decoded */
        return [
            'runtime' => self::collectPackages($decoded['packages'] ?? []),
            'dev'     => self::collectPackages($decoded['packages-dev'] ?? []),
        ];
    }

    /**
     * Decode a `composer audit --format=json` payload, or throw.
     *
     * An unreadable audit is a FAILED audit: the gate cannot read a
     * payload that is not composer's, and it must never assume "no
     * advisories" from a shape it did not understand.
     *
     * @return array<string, mixed>
     *
     * @throws RuntimeException carrying the family's exact failure text
     */
    public static function decodePayload(string $raw, string $origin): array
    {
        try {
            /** @var mixed $decoded */
            $decoded = json_decode($raw, true, 512, JSON_THROW_ON_ERROR);
        } catch (JsonException $e) {
            throw new RuntimeException(sprintf(
                "Audit payload from %s is not parseable JSON.\njson_decode: %s\nFirst 200 bytes: %s",
                $origin,
                $e->getMessage(),
                substr(trim($raw), 0, 200)
            ));
        }

        if (!is_array($decoded)) {
            throw new RuntimeException(sprintf('Audit payload from %s is not a JSON object.', $origin));
        }

        if (!array_key_exists('advisories', $decoded)) {
            throw new RuntimeException(sprintf(
                "Audit payload from %s has no \"advisories\" key.\n"
                . "composer audit --format=json always emits one, so this is not a composer audit\n"
                . 'payload and the gate cannot read it. Failing rather than assuming "no advisories".',
                $origin
            ));
        }

        /** @var array<string, mixed> $decoded */
        return $decoded;
    }

    /**
     * `composer audit --format=json` emits `[]` for an empty advisory set
     * and a package-keyed object when populated. Normalise both to a map.
     *
     * @return array<string, list<array<array-key, mixed>>>
     */
    public static function normaliseAdvisoryMap(mixed $value): array
    {
        if (!is_array($value)) {
            return [];
        }

        $map = [];

        foreach ($value as $package => $entries) {
            if (!is_array($entries)) {
                continue;
            }

            $list = [];

            foreach (array_filter($entries, 'is_array') as $entry) {
                $list[] = $entry;
            }

            $map[(string) $package] = $list;
        }

        return $map;
    }

    /**
     * Where in the lock a package sits, for the scope label on each finding.
     *
     * This is the information a "dev findings go to a separate report"
     * policy would have bought with a second reporting channel: a reader
     * sees immediately whether production ships the affected package or
     * whether only the toolchain is exposed.
     *
     * @param array{runtime: array<string, string>, dev: array<string, string>} $corpus
     */
    public static function scopeOf(string $package, array $corpus): string
    {
        if (array_key_exists($package, $corpus['runtime'])) {
            return 'require';
        }

        if (array_key_exists($package, $corpus['dev'])) {
            return 'require-dev';
        }

        return 'not in lock';
    }

    /**
     * @param array<array-key, mixed> $advisory
     */
    public static function describeAdvisory(array $advisory): string
    {
        $severity = self::stringField($advisory, 'severity');
        $cve      = self::stringField($advisory, 'cve');
        $id       = self::stringField($advisory, 'advisoryId');

        return sprintf(
            '[%s] %s — %s',
            $severity !== '' ? strtoupper($severity) : 'UNKNOWN',
            $cve !== '' ? $cve : ($id !== '' ? $id : 'unidentified'),
            self::stringField($advisory, 'title', '(no title)')
        );
    }

    /**
     * @param array<string, list<array<array-key, mixed>>>                      $advisories
     * @param array{runtime: array<string, string>, dev: array<string, string>} $corpus
     *
     * @return list<string>
     */
    public static function renderAdvisoryLines(array $advisories, array $corpus): array
    {
        $lines = [];

        foreach ($advisories as $package => $entries) {
            $affected = '';

            foreach ($entries as $entry) {
                $candidate = self::stringField($entry, 'affectedVersions');

                if ($candidate !== '') {
                    $affected = $candidate;

                    break;
                }
            }

            $locked  = $corpus['runtime'][$package] ?? $corpus['dev'][$package] ?? '';
            $lines[] = sprintf(
                '%s [%s]%s%s',
                $package,
                self::scopeOf($package, $corpus),
                $locked !== '' ? ' locked at ' . $locked : '',
                $affected !== '' ? ' (affected: ' . $affected . ')' : ''
            );

            foreach ($entries as $entry) {
                $lines[] = '  ' . self::describeAdvisory($entry);
                $link    = self::stringField($entry, 'link');

                if ($link !== '') {
                    $lines[] = '    ' . $link;
                }
            }
        }

        return $lines;
    }

    /**
     * @param array<string, list<array<array-key, mixed>>> $advisories
     */
    public static function countAdvisories(array $advisories): int
    {
        $total = 0;

        foreach ($advisories as $entries) {
            $total += count($entries);
        }

        return $total;
    }

    /**
     * @param array<string, list<array<array-key, mixed>>>                      $advisories
     * @param array{runtime: array<string, string>, dev: array<string, string>} $corpus
     *
     * @return array{require: int, 'require-dev': int, 'not in lock': int}
     */
    public static function countByScope(array $advisories, array $corpus): array
    {
        $require = 0;
        $dev     = 0;
        $unknown = 0;

        foreach (array_keys($advisories) as $package) {
            $scope = self::scopeOf($package, $corpus);

            if ($scope === 'require') {
                ++$require;
            } elseif ($scope === 'require-dev') {
                ++$dev;
            } else {
                ++$unknown;
            }
        }

        return ['require' => $require, 'require-dev' => $dev, 'not in lock' => $unknown];
    }

    /**
     * Parse a Composer version out of `composer --version` output.
     *
     * The probe itself (runProcess/exit-code policy) is script material —
     * it executes a binary. This is the pure half: text in, version or
     * null out, so callers can version_compare and render their own
     * fail-loud annotation with the exact family wording.
     */
    public static function parseComposerVersion(string $probeOutput): ?string
    {
        if (preg_match('/Composer(?:\s+version)?\s+(\d+\.\d+\.\d+)/i', $probeOutput, $matches) !== 1) {
            return null;
        }

        return $matches[1];
    }

    /**
     * Assemble the full verdict from a decoded payload and the corpus.
     *
     * Order of checks mirrors the scripts: corpus floors first (the
     * measurement may not even be trustworthy), then the unreachable
     * repositories guard, then advisory-only findings, then the blocking
     * advisories verdict. The family's exact wording is carried verbatim
     * in headline/detail so script ports render annotations without
     * re-inventing sentences, and guard tests keep pinning words they
     * already know.
     *
     * Null floors disable the matching floor check (server/hub shape);
     * plugin/theme consumers pass their own measured MIN_AUDITED_* — the
     * values stay local per H-06.
     *
     * Headline/detail wording is verbatim to the trakt S440 family. The
     * server/hub script variants phrased some sentences differently —
     * rewiring those repos onto evaluate() will change rendered text and
     * redden any in-repo pin quoting whole sentences. That is intended
     * family-unification drift: measure from red at adoption, never
     * pre-edit the local pins to match this file.
     *
     * @param array<string, mixed> $payload from decodePayload()
     * @param array{runtime: array<string, string>, dev: array<string, string>} $corpus from corpusFromLockJson()
     * @param int|null $minPackages total-corpus floor, or null for none
     * @param int|null $minDevPackages require-dev-corpus floor, or null for none
     *
     * @return array{
     *     passed: bool,
     *     exit: int,
     *     errors: list<array{headline: string, detail: list<string>}>,
     *     notices: list<array{headline: string, detail: list<string>}>,
     *     warnings: list<array{headline: string, detail: list<string>}>
     * }
     */
    public static function evaluate(
        array $payload,
        array $corpus,
        ?int $minPackages = null,
        ?int $minDevPackages = null
    ): array {
        $errors   = [];
        $notices  = [];
        $warnings = [];

        $runtime = count($corpus['runtime']);
        $dev     = count($corpus['dev']);
        $total   = $runtime + $dev;

        // "The gate ran and inspected zero packages" is the commonest
        // false pass in this estate: state what is audited, and refuse to
        // continue when the size cannot be believed.
        if ($minPackages !== null && $total < $minPackages) {
            $errors[] = [
                'headline' => sprintf(
                    'Audit corpus is %d package(s), below the floor of %d — '
                    . 'the audit covered too little to mean anything.',
                    $total,
                    $minPackages
                ),
                'detail'   => [
                    'A clean audit of a truncated corpus is indistinguishable from a clean audit.',
                    'Check that composer.lock is the real, committed lock.',
                ],
            ];
        }

        if ($minDevPackages !== null && $dev < $minDevPackages) {
            $errors[] = [
                'headline' => sprintf(
                    'Only %d require-dev package(s) in the corpus, below the floor of %d.',
                    $dev,
                    $minDevPackages
                ),
                'detail'   => [
                    'S246: this gate exists because a development-dependency exclusion silently hid a HIGH',
                    'advisory against squizlabs/php_codesniffer from every repository but one.',
                    'Do NOT restore --no-dev and do NOT lower this floor to make the gate pass.',
                ],
            ];
        }

        // An audit that could not reach its advisory source measured NOTHING.
        $unreachable = self::toStringList($payload['unreachable-repositories'] ?? []);

        if ($unreachable !== []) {
            $names = [];

            foreach ($unreachable as $repo) {
                $names[] = '  ' . $repo;
            }

            $errors[] = [
                'headline' => sprintf(
                    '%d advisory %s — the audit measured nothing.',
                    count($names),
                    count($names) === 1 ? 'repository was unreachable' : 'repositories were unreachable'
                ),
                'detail'   => $names,
            ];
        }

        // Advisory-only findings. LOUD, but they do not block.
        $ignored = self::normaliseAdvisoryMap($payload['ignored-advisories'] ?? []);

        if ($ignored !== []) {
            $notices[] = [
                'headline' => sprintf(
                    '%d security %s affecting %d package(s) %s IGNORED by composer config — acknowledged, not fixed.',
                    self::countAdvisories($ignored),
                    self::countAdvisories($ignored) === 1 ? 'advisory' : 'advisories',
                    count($ignored),
                    self::countAdvisories($ignored) === 1 ? 'is' : 'are'
                ),
                'detail'   => self::renderAdvisoryLines($ignored, $corpus),
            ];
        }

        $abandoned = self::toStringMap($payload['abandoned'] ?? []);

        if ($abandoned !== []) {
            $lines = [];

            foreach ($abandoned as $package => $replacement) {
                $lines[] = sprintf(
                    '%s [%s] — %s',
                    $package,
                    self::scopeOf($package, $corpus),
                    $replacement !== ''
                        ? 'replaced by ' . $replacement
                        : 'no replacement suggested'
                );
            }

            $warnings[] = [
                'headline' => sprintf(
                    '%d abandoned package(s). ADVISORY ONLY — this does NOT fail the build.',
                    count($lines)
                ),
                'detail'   => array_merge($lines, [
                    'Abandonment is not a vulnerability, and these are usually transitive dependencies',
                    'that cannot be fixed from this repo. Blocking on them would make every pull request',
                    'red for a reason nobody can act on, and a gate that is red for unrelated reasons',
                    'gets switched off — which is how a blind gate comes to exist in the first place.',
                ]),
            ];
        }

        // The blocking verdict — every scope, including require-dev.
        // That is the whole point of S246.
        $advisories = self::normaliseAdvisoryMap($payload['advisories']);

        if ($advisories !== []) {
            $byScope = self::countByScope($advisories, $corpus);

            $errors[] = [
                'headline' => sprintf(
                    'Security audit FAILED — %d %s affecting %d package(s) (%d require, %d require-dev).',
                    self::countAdvisories($advisories),
                    self::countAdvisories($advisories) === 1 ? 'advisory' : 'advisories',
                    count($advisories),
                    $byScope['require'],
                    $byScope['require-dev']
                ),
                'detail'   => array_merge(self::renderAdvisoryLines($advisories, $corpus), [
                    'Update the affected package(s). A require-dev advisory blocks too: the toolchain',
                    'runs on the machines holding the deploy credentials, so "it does not ship" is not',
                    '"it cannot hurt you".',
                    'If an advisory genuinely cannot be actioned, acknowledge it explicitly under',
                    'config.audit.ignore in composer.json — with a written reason — so it is recorded in',
                    'the repo and reported above as IGNORED. Do not disable this gate and do not restore',
                    '--no-dev.',
                ]),
            ];
        }

        $passed = $errors === [];

        return [
            'passed'   => $passed,
            'exit'     => $passed ? 0 : 1,
            'errors'   => $errors,
            'notices'  => $notices,
            'warnings' => $warnings,
        ];
    }

    /**
     * Extract a function's body text, comments removed — the H2 law's
     * scalpel from the S440 guard tests, ported so every repository's
     * SecurityAuditCheckTest walks the same way instead of re-copying a
     * token crawler.
     *
     * Comments are skipped rather than stripped post-hoc: the law this
     * serves pins that a call site passes AUDIT_ARGUMENTS, and a
     * lookalike mentioned inside a docblock must not satisfy the regex —
     * nor may a real call hidden in a comment count as live code.
     *
     * Brace counting is token-level BY DESIGN (trakt reference law, its
     * docblock's "braces inside comments or strings cannot shift the
     * slice"): compound tokens — string literals included — are appended
     * verbatim and never scanned character-by-character, so an unpaired
     * brace inside a literal cannot skew the slice. Scalar `{`/`}`
     * characters are the only depth signal.
     *
     * @param string $source   full PHP source of the script under guard
     * @param string $function plain function name, no sigil
     *
     * @throws RuntimeException when the function is absent or its braces
     *                          are unbalanced — both are the guard
     *                          refusing to grade a shape it cannot read
     */
    public static function functionBody(string $source, string $function): string
    {
        $tokens    = token_get_all($source);
        $count     = count($tokens);
        $signature = -1;

        for ($i = 0; $i < $count; $i++) {
            $token = $tokens[$i];

            if (!is_array($token) || $token[0] !== T_FUNCTION) {
                continue;
            }

            for ($j = $i + 1; $j < $count; $j++) {
                if (is_array($tokens[$j]) && $tokens[$j][0] === T_STRING) {
                    if ($tokens[$j][1] === $function) {
                        $signature = $j;
                    }
                    break;
                }
            }

            if ($signature !== -1) {
                break;
            }
        }

        if ($signature === -1) {
            throw new RuntimeException(sprintf(
                'Could not find function %s() in the source under guard.',
                $function
            ));
        }

        $body    = '';
        $depth   = 0;
        $started = false;

        for ($i = $signature + 1; $i < $count; $i++) {
            $token = $tokens[$i];

            if (is_array($token)) {
                if ($started && $token[0] !== T_COMMENT && $token[0] !== T_DOC_COMMENT) {
                    $body .= $token[1];
                }

                continue;
            }

            if ($token === '{') {
                $depth++;
                $started = true;

                if ($depth > 1) {
                    $body .= $token;
                }

                continue;
            }

            if ($token === '}') {
                $depth--;

                if ($depth === 0) {
                    return trim($body);
                }

                $body .= $token;

                continue;
            }

            if ($started) {
                $body .= $token;
            }
        }

        throw new RuntimeException(sprintf(
            'Could not find the closing brace of %s() — unbalanced braces.',
            $function
        ));
    }

    /**
     * Count string-literal tokens whose exact text equals $wanted — the
     * spawn-site law's counter: prose, comments, and interpolated halves
     * cannot satisfy it, only a real literal can. Ported from the S440
     * guard tests so "exactly one 'audit' argument" is measured with one
     * shared definition across the family.
     */
    public static function countStringLiteralsEqualTo(string $source, string $wanted): int
    {
        $found = 0;

        foreach (token_get_all($source) as $token) {
            if (is_array($token) && $token[0] === T_CONSTANT_ENCAPSED_STRING) {
                if (trim($token[1], "'\"") === $wanted) {
                    $found++;
                }
            }
        }

        return $found;
    }
}
