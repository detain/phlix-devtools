<?php

/**
 * Phlix devtools component: AuditGateScannerTest.
 *
 * @copyright 2026 Joe Huss <detain@interserver.net>
 * @license   MIT
 */

declare(strict_types=1);

namespace Phlix\Devtools\Tests\Unit;

use PHPUnit\Framework\TestCase;
use Phlix\Devtools\AuditGateScanner;
use RuntimeException;

/**
 * Behavior pins for the audit-gate engine: the S246 policy (every scope
 * blocks), the cannot-measure fails (floors, unreachable repositories,
 * unreadable payloads), the advisory-only arms (abandoned, ignored) and
 * the exact family wording carried so scripts and guard tests can keep
 * asserting the sentences they already know.
 */
final class AuditGateScannerTest extends TestCase
{
    /**
     * @param array<string, string>    $runtime
     * @param array<string, string>    $dev
     *
     * @return array{runtime: array<string, string>, dev: array<string, string>}
     */
    private function corpus(array $runtime, array $dev): array
    {
        return ['runtime' => $runtime, 'dev' => $dev];
    }

    /**
     * @return array{runtime: array<string, string>, dev: array<string, string>}
     */
    private function fullCorpus(): array
    {
        $runtime = [];
        for ($i = 0; $i < 20; $i++) {
            $runtime['vendor/pkg' . $i] = '1.0.' . $i;
        }

        $dev = [];
        for ($i = 0; $i < 24; $i++) {
            $dev['vendor/devpkg' . $i] = '2.0.' . $i;
        }

        return $this->corpus($runtime, $dev);
    }

    public function testCleanAuditPassesAndCarriesNoAnnotations(): void
    {
        $verdict = AuditGateScanner::evaluate(
            ['advisories' => []],
            $this->fullCorpus(),
            28,
            24
        );

        $this->assertTrue($verdict['passed']);
        $this->assertSame(0, $verdict['exit']);
        $this->assertSame([], $verdict['errors']);
        $this->assertSame([], $verdict['notices']);
        $this->assertSame([], $verdict['warnings']);
    }

    public function testRequireDevAdvisoryBlocksPerS246(): void
    {
        $corpus = $this->corpus(
            ['vendor/a' => '1.0.0'],
            ['squizlabs/php_codesniffer' => '4.0.1']
        );
        $payload = [
            'advisories' => [
                'squizlabs/php_codesniffer' => [[
                    'severity'         => 'high',
                    'cve'              => 'CVE-2024-1234',
                    'title'            => 'OS command injection',
                    'affectedVersions' => '<4.0.2',
                    'link'             => 'https://example.test/advisory',
                ]],
            ],
        ];

        $verdict = AuditGateScanner::evaluate($payload, $corpus);

        $this->assertFalse($verdict['passed']);
        $this->assertSame(1, $verdict['exit']);
        $this->assertCount(1, $verdict['errors']);

        $error = $verdict['errors'][0];
        $this->assertSame(
            'Security audit FAILED — 1 advisory affecting 1 package(s) (0 require, 1 require-dev).',
            $error['headline']
        );
        $this->assertSame(
            'squizlabs/php_codesniffer [require-dev] locked at 4.0.1 (affected: <4.0.2)',
            $error['detail'][0]
        );
        $this->assertSame('  [HIGH] CVE-2024-1234 — OS command injection', $error['detail'][1]);
        $this->assertSame('    https://example.test/advisory', $error['detail'][2]);
    }

    public function testCorpusBelowTotalFloorBlocks(): void
    {
        $corpus  = $this->corpus(['vendor/a' => '1.0.0'], []);
        $verdict = AuditGateScanner::evaluate(['advisories' => []], $corpus, 28, null);

        $this->assertFalse($verdict['passed']);
        $this->assertSame(
            'Audit corpus is 1 package(s), below the floor of 28 — the audit covered too little to mean anything.',
            $verdict['errors'][0]['headline']
        );
        $this->assertStringContainsString(
            'indistinguishable from a clean audit',
            $verdict['errors'][0]['detail'][0]
        );
    }

    public function testEmptyDevHalfBlocksPerS246History(): void
    {
        $corpus  = $this->corpus(['vendor/a' => '1.0.0', 'vendor/b' => '1.0.0'], []);
        $verdict = AuditGateScanner::evaluate(['advisories' => []], $corpus, 1, 24);

        $this->assertFalse($verdict['passed']);
        $this->assertSame(
            'Only 0 require-dev package(s) in the corpus, below the floor of 24.',
            $verdict['errors'][0]['headline']
        );
        $this->assertStringContainsString(
            'Do NOT restore --no-dev and do NOT lower this floor',
            implode("\n", $verdict['errors'][0]['detail'])
        );
    }

    public function testNullableFloorsFitTheFloorlessServerVariant(): void
    {
        $corpus  = $this->corpus(['vendor/a' => '1.0.0'], []);
        $verdict = AuditGateScanner::evaluate(['advisories' => []], $corpus, null, null);

        $this->assertTrue($verdict['passed']);
    }

    public function testUnreachableRepositoryBlocksBecauseNothingWasMeasured(): void
    {
        $verdict = AuditGateScanner::evaluate(
            ['advisories' => [], 'unreachable-repositories' => ['https://packagist.org']],
            $this->fullCorpus()
        );

        $this->assertFalse($verdict['passed']);
        $this->assertSame(
            '1 advisory repository was unreachable — the audit measured nothing.',
            $verdict['errors'][0]['headline']
        );
        $this->assertSame('  https://packagist.org', $verdict['errors'][0]['detail'][0]);
    }

    public function testAbandonedWarnsButDoesNotBlock(): void
    {
        $verdict = AuditGateScanner::evaluate(
            ['advisories' => [], 'abandoned' => ['fgrosse/phpasn1' => '']],
            $this->corpus(['fgrosse/phpasn1' => '2.1.0'], [])
        );

        $this->assertTrue($verdict['passed']);
        $this->assertCount(0, $verdict['errors']);
        $this->assertSame(
            '1 abandoned package(s). ADVISORY ONLY — this does NOT fail the build.',
            $verdict['warnings'][0]['headline']
        );
        $this->assertSame(
            'fgrosse/phpasn1 [require] — no replacement suggested',
            $verdict['warnings'][0]['detail'][0]
        );
        $this->assertStringContainsString(
            'gets switched off — which is how a blind gate comes to exist in the first place.',
            implode("\n", $verdict['warnings'][0]['detail'])
        );
    }

    public function testIgnoredAdvisoriesSurfaceAsLoudNotices(): void
    {
        $verdict = AuditGateScanner::evaluate(
            [
                'advisories'         => [],
                'ignored-advisories' => [
                    'vendor/kept' => [
                        ['severity' => 'low', 'cve' => 'CVE-1', 'title' => 'one'],
                        ['severity' => 'low', 'cve' => 'CVE-2', 'title' => 'two'],
                    ],
                ],
            ],
            $this->corpus(['vendor/kept' => '3.0.0'], [])
        );

        $this->assertTrue($verdict['passed']);
        $this->assertSame(
            '2 security advisories affecting 1 package(s) are IGNORED by composer config — acknowledged, not fixed.',
            $verdict['notices'][0]['headline']
        );
    }

    public function testDecodePayloadRejectsUnparseableJson(): void
    {
        $this->expectException(RuntimeException::class);
        $this->expectExceptionMessage('is not parseable JSON');

        AuditGateScanner::decodePayload('not json at all', 'composer audit');
    }

    public function testDecodePayloadRejectsNonObject(): void
    {
        $this->expectException(RuntimeException::class);
        $this->expectExceptionMessage('is not a JSON object');

        AuditGateScanner::decodePayload('"a string"', 'composer audit');
    }

    public function testDecodePayloadRequiresTheAdvisoriesKey(): void
    {
        $this->expectException(RuntimeException::class);
        $this->expectExceptionMessage('has no "advisories" key');

        AuditGateScanner::decodePayload('{"other":1}', 'composer audit');
    }

    public function testDecodePayloadAcceptsComposerEmptyArrayShape(): void
    {
        $payload = AuditGateScanner::decodePayload('{"advisories":[]}', 'composer audit');

        $this->assertSame([], AuditGateScanner::normaliseAdvisoryMap($payload['advisories']));
    }

    public function testCorpusFromLockJsonRejectsEmptyAndUnshapedInput(): void
    {
        $this->expectException(RuntimeException::class);
        $this->expectExceptionMessage('is empty');

        AuditGateScanner::corpusFromLockJson('  ', 'composer.lock at "/app/composer.lock"');
    }

    public function testCorpusFromLockJsonRequiresPackagesKey(): void
    {
        $this->expectException(RuntimeException::class);
        $this->expectExceptionMessage('this is not a composer lock');

        AuditGateScanner::corpusFromLockJson('{"nope":1}', 'composer.lock');
    }

    public function testCollectPackagesSkipsAnonymousAndDefaultsVersion(): void
    {
        $packages = AuditGateScanner::collectPackages([
            ['name' => 'vendor/ok', 'version' => '1.2.3'],
            ['version' => 'ignored, no name'],
            'string entry filtered out',
            ['name' => 'vendor/noversion'],
        ]);

        $this->assertSame(['vendor/ok' => '1.2.3', 'vendor/noversion' => 'unknown'], $packages);
    }

    public function testScopeOfCoversAllThreeArms(): void
    {
        $corpus = $this->corpus(['in/require' => '1'], ['in/dev' => '1']);

        $this->assertSame('require', AuditGateScanner::scopeOf('in/require', $corpus));
        $this->assertSame('require-dev', AuditGateScanner::scopeOf('in/dev', $corpus));
        $this->assertSame('not in lock', AuditGateScanner::scopeOf('elsewhere/pkg', $corpus));
    }

    public function testParseComposerVersion(): void
    {
        $this->assertSame('2.10.1', AuditGateScanner::parseComposerVersion('Composer version 2.10.1 2026-01-01'));
        $this->assertSame('2.4.0', AuditGateScanner::parseComposerVersion('Composer 2.4.0'));
        $this->assertNull(AuditGateScanner::parseComposerVersion('some totally different tool'));
    }

    public function testFunctionBodyExtractsCodeWithoutComments(): void
    {
        $source = "<?php\n"
            . "function captureAuditPayload(string \$bin): string\n"
            . "{\n"
            . "    // runProcess(\$bin, 'audit') is a decoy in this comment\n"
            . "    /* docblock AUDIT_ARGUMENTS decoy */\n"
            . "    \$result = runProcess(array_merge([\$bin], AUDIT_ARGUMENTS));\n"
            . "    return \$result['stdout'];\n"
            . "}\n";

        $body = AuditGateScanner::functionBody($source, 'captureAuditPayload');

        $this->assertStringNotContainsString('decoy', $body);
        $this->assertSame(1, substr_count($body, 'runProcess('));
        $this->assertSame(1, preg_match('/runProcess\s*\([^;]*AUDIT_ARGUMENTS/', $body));
    }

    public function testFunctionBodyIgnoresUnpairedBraceInsideStringLiteral(): void
    {
        // Token-level counting law (trakt design point): a `{` that lives
        // inside a string literal is not code — it must not skew the
        // slice. A character-level walker would depth-miscount here and
        // throw "unbalanced braces"; the scalpel returns the body intact.
        $source = "<?php\n"
            . "function target(): string\n"
            . "{\n"
            . "    \$brace = '{';\n"
            . "    return \$brace;\n"
            . "}\n"
            . "function neighbour(): int\n"
            . "{\n"
            . "    return 1;\n"
            . "}\n";

        $body = AuditGateScanner::functionBody($source, 'target');

        $this->assertStringContainsString("return \$brace;", $body);
        $this->assertStringNotContainsString('neighbour', $body);
    }

    public function testFunctionBodyThrowsForMissingFunction(): void
    {
        $this->expectException(RuntimeException::class);
        $this->expectExceptionMessage('Could not find function ghostFn()');

        AuditGateScanner::functionBody("<?php\nfunction other(): void\n{\n}\n", 'ghostFn');
    }

    public function testFunctionBodyThrowsOnUnbalancedBraces(): void
    {
        $this->expectException(RuntimeException::class);
        $this->expectExceptionMessage('unbalanced braces');

        AuditGateScanner::functionBody("<?php\nfunction foo(): void\n{\n    echo 'x';\n", 'foo');
    }

    public function testCountStringLiteralsIgnoresProse(): void
    {
        $source = "<?php\n"
            . "// mention 'audit' in a line comment\n"
            . "/** docblock 'audit' too */\n"
            . "\$argv = ['audit', \"audit\", '--locked'];\n";

        $this->assertSame(2, AuditGateScanner::countStringLiteralsEqualTo($source, 'audit'));
    }

    public function testAuditArgumentsConstantIsTheWholeFlagList(): void
    {
        $this->assertSame(
            ['audit', '--locked', '--format=json', '--no-interaction'],
            AuditGateScanner::AUDIT_ARGUMENTS
        );
    }
}
