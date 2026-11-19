<?php

/**
 * Phlix devtools component: StaticAnalysisScopeScanner.
 *
 * @copyright 2026 Joe Huss <detain@interserver.net>
 * @license   MIT
 *
 * Mechanism helpers for the estate's "what does the analysis actually see"
 * guard tests, extracted per dupe-scan finding H-06 out of
 * phlix-server/tests/Unit/Support/StaticAnalysisScopeTest.php and its
 * reading-mates (the workflow-pin helpers inside the S440 family's
 * SecurityAuditCheckTest, and the server Static-Analysis gates' own
 * shape-pins). These tests answer one question in many shapes: did a CI
 * or config edit silently change what the tools scan — a step whose run:
 * line was neutered, an <ignore> directory quietly widened, a job slice
 * that no longer contains the invocation it is supposed to guard?
 *
 * The walkers are deliberately regex/token level rather than a YAML
 * library: the estate law they serve is byte-anchored (the guard tests
 * pin exact strings like `- name: ...` and `run: ...`), and pulling a
 * parser dependency into this package would make the library disagree
 * with the literal text the CI runner itself consumes. What the estate
 * pins, this scanner sees.
 *
 * Everything here returns data; every assert stays local. A returned
 * list of zero bodies is a legitimate answer — whether zero is a failure
 * is the consuming repository's decision (its guard tests assert
 * count === 1, containment, equality to a pinned command). That split is
 * the whole point of H-06: the algorithms are shared, the teeth are not.
 */

declare(strict_types=1);

namespace Phlix\Devtools;

use RuntimeException;

/**
 * Pure text walkers over GitHub workflow YAML and phpstan/psalm XML.
 *
 * Stateless static methods; same input always yields the same output.
 */
final class StaticAnalysisScopeScanner
{
    /**
     * Strip YAML comments the way the estate guard tests do: per line,
     * whole-line and trailing `# ...` alike.
     *
     * This is load-bearing, not cosmetic. A trailing comment can rewrite
     * what a run: line appears to execute — the exact bypass the server
     * guard names in its own doctrine: appending `|| true` after the
     * invocation text looks harmless to a contains-assert but neuters the
     * step. Comparing extracted values BEFORE comment-stripping would
     * compare a fiction; the pin is only real after this pass.
     */
    public static function stripYamlComments(string $yaml): string
    {
        return implode("\n", array_map(
            /** @param string $line */
            static function (string $line): string {
                return (string) preg_replace('/(?:^|\s)#.*$/', '', $line);
            },
            explode("\n", $yaml)
        ));
    }

    /**
     * Slice a workflow from a job-definition anchor to end of file.
     *
     * The S440 family slices from `composer-audit:` to EOF so that "the
     * gate exists exactly once and runs exactly one bare command" is
     * asserted against the job's own region rather than the whole file —
     * a second, poisoned invocation further down cannot hide inside a
     * contains-assert.
     *
     * @param string $yaml   workflow text, already through stripYamlComments()
     * @param string $anchor job key as it appears in the YAML (e.g. 'composer-audit:')
     *
     * @throws RuntimeException when the anchor is absent — slicing a
     *                          missing region silently would return ""
     *                          and every downstream pin would "pass" on
     *                          nothing. Fail loud instead.
     */
    public static function jobSlice(string $yaml, string $anchor): string
    {
        $start = strpos($yaml, $anchor);
        if ($start === false) {
            throw new RuntimeException("workflow has no job anchor '{$anchor}' — nothing to slice");
        }

        return substr($yaml, $start);
    }

    /**
     * Every `run:` value inside a text region, trimmed, in order.
     *
     * Captures the raw value with a lazy body and trailing-whitespace
     * clamp so a line's command text is exactly what the runner sees.
     * Callers assert on this list's COUNT and equality (the H1 law: the
     * slice holds exactly one run line, equal to the bare invocation —
     * `|| true` appended makes it a different, non-equal string).
     *
     * @return list<string>
     */
    public static function runLines(string $region): array
    {
        $matches = [];
        if (preg_match_all('/^\s*run:[ \t]*(.*?)[ \t]*$/m', $region, $matches) === false) {
            return [];
        }

        return array_map('trim', $matches[1]);
    }

    /**
     * Bodies of `run:` keys belonging to steps named exactly $stepName.
     *
     * Ported from the server guard's workflowStepRunBodies(): it matches
     * `- name: <stepName>` lines and probes the next ≤3 lines for the
     * step's `run:`. The 3-line window is deliberate — a body more than
     * that below a name is some other step's; widening the probe would
     * invent associations the YAML does not state.
     *
     * Returns ALL matches; the per-repo guard decides whether zero or
     * several is a failure (its own workflowStepRun helper asserts
     * count === 1). Note the input is raw workflow text here, matching
     * the original helper — it never strips comments because the bodies
     * it reads include them verbatim for the value-pins.
     *
     * @return list<string>
     */
    public static function stepRunBodies(string $workflowText, string $stepName): array
    {
        $lines = explode("\n", $workflowText);
        $bodies = [];
        $count = count($lines);

        for ($index = 0; $index < $count; $index++) {
            if (trim($lines[$index]) !== '- name: ' . $stepName) {
                continue;
            }

            for ($probe = $index + 1; $probe < $index + 4 && $probe < $count; $probe++) {
                if (preg_match('/^\s*run:\s*(.+)$/', $lines[$probe], $match) === 1) {
                    $bodies[] = $match[1];
                    break;
                }
            }
        }

        return $bodies;
    }

    /**
     * Inner text of one XML element (first occurrence), e.g. <projectFiles>
     * or <issues> inside a phpstan/psalm config.
     *
     * @throws RuntimeException when the element is absent — the estate
     *                          helpers self::fail on an empty match; a
     *                          library cannot fail a test, but it must
     *                          not hand back "" and let a shape-pin pass
     *                          vacuously either.
     */
    public static function xmlBlock(string $config, string $element): string
    {
        $pattern = '#<' . preg_quote($element, '#') . '>(.*?)</' . preg_quote($element, '#') . '>#s';
        if (preg_match($pattern, $config, $match) !== 1) {
            throw new RuntimeException("config has no <{$element}> block");
        }

        return $match[1];
    }

    /**
     * `<directory name="..."/>` declarations inside a block, ignoring any
     * that live under an <ignoreFiles> child.
     *
     * Blank-then-scan: removing the <ignoreFiles> subtree first means an
     * <ignoreFiles><directory .../></ignoreFiles> entry can never be
     * mistaken for a scanned root, which is exactly the confusion the
     * scope guards are built to prevent.
     *
     * @return list<string>
     */
    public static function xmlDirectoryNames(string $block): array
    {
        $flat = (string) preg_replace('#<ignoreFiles>.*?</ignoreFiles>#s', '', $block);
        $matches = [];
        preg_match_all('#<directory name="([^"]+)"\s*/>#s', $flat, $matches);

        return $matches[1];
    }

    /**
     * `<file name="..."/>` declarations, restricted to the <ignoreFiles>
     * child (the one place a config is allowed to name single files).
     *
     * @return list<string>
     */
    public static function xmlFileNames(string $block): array
    {
        if (preg_match('#<ignoreFiles>(.*?)</ignoreFiles>#s', $block, $match) !== 1) {
            return [];
        }

        $matches = [];
        preg_match_all('#<file name="([^"]+)"\s*/>#s', $match[1], $matches);

        return $matches[1];
    }

    /**
     * Read a file or throw — the estate guard tests do this in setUp with
     * a self::fail; a library cannot fail a test it is not part of, so it
     * throws a loud, path-carrying RuntimeException instead. An
     * unreadable scan input must never read as "empty file".
     */
    public static function readFileOrFail(string $path): string
    {
        $contents = @file_get_contents($path);
        if ($contents === false) {
            throw new RuntimeException("cannot read scan input: {$path}");
        }

        return $contents;
    }
}
