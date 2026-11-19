<?php

/**
 * Phlix devtools component: UnusedImportScanner.
 *
 * @copyright 2026 Joe Huss <detain@interserver.net>
 * @license   MIT
 *
 * The estate-wide "no dead imports" walk, extracted per dupe-scan finding
 * H-06 out of phlix-server/tests/Unit/Support/UnusedImportGuardTest.php
 * (its sister lives in phlix-hub under the same name). The algorithms are
 * library material — tokenisation, import-span masking, conservative usage
 * detection — and were duplicated byte-for-byte between the repositories.
 * What stays LOCAL to each repository is the teeth: the guarded root list,
 * the scanned-file floor (the server guard demands > 1000 files; a
 * four-file toy tree must not be able to pass a thousand-file repo's
 * gate), and the exact expected-row pins for planted regressions.
 *
 * Ruling R5 (conservative reporting): a short name referenced ONLY inside
 * a docblock or comment counts as USED. The gate's job is catching imports
 * nobody mentions anywhere; a @see/typed-doc reference is a human being
 * told the class matters, and false positives train people to weaken the
 * gate. The conservative arm is load-bearing — do not relax it here.
 *
 * Fail-safe shape parsing (import parse-failure = never reported): when
 * parseImportNames() meets a token that is not part of the grammar of an
 * import statement it returns null and the import is skipped entirely.
 * A scanner that mis-parses must go quiet, not invent findings — the
 * closure binder `function () use ($x)` is the canonical non-import that
 * reaches depth-zero T_USE and must never be reported.
 */

declare(strict_types=1);

namespace Phlix\Devtools;

use RecursiveCallbackFilterIterator;
use RecursiveDirectoryIterator;
use RecursiveIteratorIterator;
use RuntimeException;
use SplFileInfo;

/**
 * Pure token-level unused-import walker shared by the estate guard tests.
 *
 * Every method is static and free of repository state: feed it source or
 * a directory tree, get findings rows back. No writes, no globals.
 */
final class UnusedImportScanner
{
    /**
     * Path segments pruned from every tree walk. Vendored and generated
     * code is not ours to police; walking it would also make the guard
     * gate slow enough that someone eventually switches it off — which
     * is how a blind gate comes to exist in the first place.
     *
     * @var list<string>
     */
    public const DEFAULT_EXCLUDED_SEGMENTS = ['vendor', 'node_modules', '.git'];

    /**
     * Scan one PHP source string for depth-zero `use` imports whose short
     * name appears nowhere in the file outside the import statement itself.
     *
     * @param string $src full file contents (must include the `<?php` opener)
     *
     * @return list<array{line: int, stmt: string}> one row per unused import,
     *                                            in file order; `stmt` is the
     *                                            whitespace-normalised statement
     */
    public static function scanSource(string $src): array
    {
        $tokens = token_get_all($src);

        /** @var list<array{0: int|string, 1: string, 2: int}> $norm */
        $norm = [];
        $line = 1;
        foreach ($tokens as $token) {
            if (is_array($token)) {
                $norm[] = [$token[0], $token[1], $token[2]];
                $line = $token[2];
            } else {
                $norm[] = [0, $token, $line];
                if ($token === "\n") {
                    $line++;
                }
            }
        }

        /** @var list<array{line: int, names: array<string, string>, stmt: string}> $imports */
        $imports = [];
        /** @var array<int, true> $importSpan token indexes covered by import statements */
        $importSpan = [];

        $depth = 0;
        $count = count($norm);
        for ($i = 0; $i < $count; $i++) {
            $token = $norm[$i];
            if ($token[1] === '{' || $token[0] === T_CURLY_OPEN || $token[0] === T_DOLLAR_OPEN_CURLY_BRACES) {
                $depth++;
                continue;
            }
            if ($token[1] === '}') {
                $depth--;
                continue;
            }
            if ($token[0] !== T_USE || $depth !== 0) {
                continue;
            }

            // Gather the full `use ...;` statement, tolerating braces for
            // group imports (`use Foo\{Bar, Baz};`).
            $stmt = '';
            $end = $i;
            $gdepth = 0;
            for ($j = $i; $j < $count; $j++) {
                $piece = $norm[$j][1];
                $stmt .= $piece;
                if ($piece === '{') {
                    $gdepth++;
                } elseif ($piece === '}') {
                    $gdepth--;
                } elseif ($piece === ';' && $gdepth === 0) {
                    $end = $j;
                    break;
                }
            }

            $names = self::parseImportNames($norm, $i, $end);
            if ($names === null) {
                // Unrecognised `use` shape (a closure binder, or grammar we
                // do not understand): never report, never guess.
                continue;
            }

            $imports[] = ['line' => $token[2], 'names' => $names, 'stmt' => $stmt];
            for ($j = $i; $j <= $end; $j++) {
                $importSpan[$j] = true;
            }
            $i = $end;
        }

        // Usage pass: every T_STRING outside import spans marks its
        // lower-cased short name live; comments/docblocks count under R5.
        /** @var array<string, true> $used */
        $used = [];
        foreach ($norm as $index => $token) {
            if (isset($importSpan[$index])) {
                continue;
            }
            if ($token[0] === T_STRING) {
                $used[strtolower($token[1])] = true;
            } elseif ($token[0] === T_DOC_COMMENT || $token[0] === T_COMMENT) {
                foreach ($imports as $import) {
                    foreach ($import['names'] as $short => $_) {
                        if (preg_match('/\b' . preg_quote((string) $short, '/') . '\b/', $token[1]) === 1) {
                            $used[strtolower((string) $short)] = true;
                        }
                    }
                }
            }
        }

        $hits = [];
        foreach ($imports as $import) {
            foreach (array_keys($import['names']) as $short) {
                if (isset($used[strtolower((string) $short)])) {
                    continue;
                }
                $hits[] = [
                    'line' => $import['line'],
                    'stmt' => (string) preg_replace('/\s+/', ' ', trim($import['stmt'])),
                ];
            }
        }

        return $hits;
    }

    /**
     * Parse the name list of a depth-zero import statement.
     *
     * Display values are the import text WITHOUT the guard row's trailing
     * semicolon (`use X as Y`, not `use X as Y;`). Row output through
     * scanSource/unusedImportsInFile is unaffected — rows carry the full
     * normalised statement — but a consumer pinning parseImportNames()
     * output directly must re-measure from red.
     *
     * A `use` statement unterminated at EOF (invalid PHP) yields no
     * statement here and so goes unreported — narrower than the guards,
     * which parse to EOF; fail-safe-quiet is the accepted posture on
     * malformed source.
     *
     * @param list<array{0: int|string, 1: string, 2: int}> $norm normalised token list
     * @param int                                           $start index of the T_USE token
     * @param int                                           $end   index of the statement's ';'
     *
     * @return array<string, string>|null short-name => display text, or null
     *                                    when the shape is not an import we
     *                                    claim to understand (fail-safe)
     */
    public static function parseImportNames(array $norm, int $start, int $end): ?array
    {
        /** @var array<string, string> $names */
        $names = [];
        $pending = '';
        $alias = null;

        for ($i = $start + 1; $i <= $end; $i++) {
            $token = $norm[$i];
            $id = $token[0];

            if ($id === T_WHITESPACE || $id === T_FUNCTION || $id === T_CONST || $id === T_NS_SEPARATOR) {
                continue;
            }

            if ($id === T_NAME_QUALIFIED || $id === T_NAME_FULLY_QUALIFIED || $id === T_STRING) {
                if ($alias !== null) {
                    // `use Foo as alias_fn` — an unexpected token where the
                    // alias belongs; bail rather than mis-report.
                    return null;
                }
                $pending .= $pending === '' ? $token[1] : '\\' . $token[1];
                continue;
            }

            if ($id === T_AS) {
                $i++;
                while ($i <= $end && $norm[$i][0] === T_WHITESPACE) {
                    $i++;
                }
                $alias = $i <= $end ? $norm[$i][1] : null;
                continue;
            }

            if ($token[1] === '{') {
                // Group import boundary: names inside commit individually.
                $pending = '';
                $alias = null;
                continue;
            }

            if ($token[1] === ',' || $token[1] === ';' || $token[1] === '}') {
                if ($pending !== '') {
                    $short = $alias ?? self::lastSegment($pending);
                    $names[$short] = 'use ' . $pending . ($alias !== null ? ' as ' . $alias : '');
                }
                $pending = '';
                $alias = null;
                continue;
            }

            // Anything else (e.g. '(' of a closure binder) — not an import.
            return null;
        }

        return $names === [] ? null : $names;
    }

    /**
     * Final namespace segment of a (possibly aliased-prefixed) name.
     */
    public static function lastSegment(string $fqcn): string
    {
        $pos = strrpos($fqcn, '\\');

        return $pos === false ? $fqcn : substr($fqcn, $pos + 1);
    }

    /**
     * Collect every .php file under a directory, pruned at excluded
     * segments, sorted for deterministic rows.
     *
     * S345 floor, ported with the algorithm: a tree that yields zero PHP
     * files is not a clean tree — it is a scanner pointed at the wrong
     * path, a mis-mounted volume, or a broken glob. Returning an empty
     * list there would let a misconfigured gate advertise "no unused
     * imports" forever; silence would look like success. We throw loudly
     * instead. The check is applied twice (pre-glob and post-walk) exactly
     * as the estate guard does, because either half alone can pass a
     * degenerate tree.
     *
     * Repositories whose "no .php files" condition is legitimately fine
     * may opt out with $failOnEmpty = false — but the estate guard tests
     * must keep the default, and that is the point of this library.
     *
     * @param string       $dir               absolute directory to walk
     * @param list<string> $excludedSegments   path segments pruned anywhere in the tree
     * @param bool         $failOnEmpty       throw when the walk finds no PHP file (default: true)
     *
     * @return list<string> absolute file paths, sorted
     *
     * @throws RuntimeException when $failOnEmpty and the tree holds no .php file
     */
    public static function phpFiles(
        string $dir,
        array $excludedSegments = self::DEFAULT_EXCLUDED_SEGMENTS,
        bool $failOnEmpty = true
    ): array {
        if ($failOnEmpty && glob($dir . '/*') === []) {
            // Cheap pre-check before the iterator builds anything: a
            // directory holding nothing at all is a misconfigured scan,
            // while one holding only subdirectories is legitimate.
            self::assertNonEmptyScanResult($dir, []);
        }

        $iterator = new RecursiveIteratorIterator(
            new RecursiveCallbackFilterIterator(
                new RecursiveDirectoryIterator($dir, RecursiveDirectoryIterator::SKIP_DOTS),
                /** @param mixed $current */
                function ($current) use ($excludedSegments): bool {
                    if (!$current instanceof SplFileInfo) {
                        // FilesystemIterator's union can carry non-SplFileInfo
                        // entries on some hosts; prune them rather than fatal.
                        return false;
                    }
                    if ($current->isDir()) {
                        return !in_array($current->getFilename(), $excludedSegments, true);
                    }

                    return $current->getExtension() === 'php';
                }
            )
        );

        $files = [];
        foreach ($iterator as $file) {
            if (!$file instanceof SplFileInfo) {
                continue;
            }
            $files[] = $file->getPathname();
        }
        sort($files);

        if ($failOnEmpty) {
            self::assertNonEmptyScanResult($dir, $files);
        }

        return $files;
    }

    /**
     * Unused-import rows for one file, formatted exactly like the estate
     * guard output: "<relative-path>:<line>  <normalised-statement>".
     *
     * @param string $file absolute path
     * @param string $root repository root the path is reported relative to
     *
     * @return list<string> finding rows (empty when clean)
     *
     * @throws RuntimeException when the file cannot be read — a missing
     *                          scan target is the S345 failure class again
     */
    public static function unusedImportsInFile(string $file, string $root): array
    {
        $src = @file_get_contents($file);
        if ($src === false) {
            throw new RuntimeException("scanner cannot read file: {$file}");
        }

        $rows = [];
        foreach (self::scanSource($src) as $hit) {
            $rows[] = substr($file, strlen($root) + 1) . ':' . $hit['line'] . '  ' . $hit['stmt'];
        }

        return $rows;
    }

    /**
     * Walk a set of guarded roots and return every finding row plus the
     * number of files actually scanned.
     *
     * Roots are expected to be DIRECTORIES: anything else (including a
     * stray file path) is skipped silently by design — copying the guard
     * family's `is_dir` gate. Loose repository-top-level .php files are
     * therefore NOT covered here; every consumer's guard test keeps its
     * own local root-glob arm (`testTopLevelEstatePhpFilesAreGuarded`)
     * for them. Do not delete that local arm on adoption.
     *
     * The `files` figure exists so each repository's guard test can pin
     * its OWN floor against it (server: > 1000). The floor is deliberately
     * not a parameter here: a library default floor would be wrong for
     * every consumer at once and invites copy-paste decay — the opposite
     * of what H-06 is for.
     *
     * Roots that do not exist are skipped (not every consumer ships the
     * same layout); the S345 throw still fires on roots that exist but
     * hold no PHP.
     *
     * @param list<string> $roots            absolute guarded directories
     * @param string       $repoRoot         absolute repository root (row paths are relative to it)
     * @param list<string> $excludedSegments path segments pruned anywhere in the tree
     *
     * @return array{rows: list<string>, files: int}
     */
    public static function scanTree(
        array $roots,
        string $repoRoot,
        array $excludedSegments = self::DEFAULT_EXCLUDED_SEGMENTS
    ): array {
        $rows = [];
        $files = 0;

        foreach ($roots as $root) {
            if (!is_dir($root)) {
                continue;
            }
            foreach (self::phpFiles($root, $excludedSegments) as $file) {
                $files++;
                foreach (self::unusedImportsInFile($file, $repoRoot) as $row) {
                    $rows[] = $row;
                }
            }
        }

        return ['rows' => $rows, 'files' => $files];
    }

    /**
     * S345: refuse to bless an empty scan as a clean one.
     *
     * @param list<string> $files walk result for the directory
     *
     * @throws RuntimeException
     */
    private static function assertNonEmptyScanResult(string $dir, array $files): void
    {
        if ($files !== []) {
            return;
        }

        throw new RuntimeException("scanner wired to a tree with no .php files: {$dir}");
    }
}
