<?php

/**
 * Phlix devtools component: StaticAnalysisScopeScannerTest.
 *
 * @copyright 2026 Joe Huss <detain@interserver.net>
 * @license   MIT
 */

declare(strict_types=1);

namespace Phlix\Devtools\Tests\Unit;

use PHPUnit\Framework\TestCase;
use Phlix\Devtools\StaticAnalysisScopeScanner;
use RuntimeException;

/**
 * Behavior pins for the workflow/XML walkers: what they must extract,
 * what they must refuse (missing anchors, missing blocks), and the two
 * anti-bypass properties the estate guards lean on — comments cannot
 * forge or hide a value, and the step-name probe window does not invent
 * associations the YAML never stated.
 */
final class StaticAnalysisScopeScannerTest extends TestCase
{
    public function testStripYamlCommentsRemovesWholeLineAndTrailingComments(): void
    {
        $yaml = "# job-level comment\n"
            . "steps:\n"
            . "  - run: composer audit --locked  # --no-dev would be fatal here\n"
            . "  - run: php scripts/security-audit-check.php\n";

        $stripped = StaticAnalysisScopeScanner::stripYamlComments($yaml);

        $this->assertStringNotContainsString('--no-dev', $stripped);
        $this->assertStringContainsString('run: composer audit --locked', $stripped);
        $this->assertStringContainsString('run: php scripts/security-audit-check.php', $stripped);
    }

    public function testJobSliceRunsFromAnchorToEndOfInput(): void
    {
        $yaml = "jobs:\n  build:\n    steps: []\n  composer-audit:\n    runs-on: x\n    steps: []\n";

        $slice = StaticAnalysisScopeScanner::jobSlice($yaml, 'composer-audit:');

        $this->assertStringStartsWith('composer-audit:', $slice);
        $this->assertStringNotContainsString('build:', $slice);
    }

    public function testJobSliceThrowsWhenAnchorAbsent(): void
    {
        $this->expectException(RuntimeException::class);
        $this->expectExceptionMessage('nothing to slice');

        StaticAnalysisScopeScanner::jobSlice("jobs: []\n", 'composer-audit:');
    }

    public function testRunLinesReturnsEveryRunValueTrimmed(): void
    {
        $region = "      run:   php scripts/security-audit-check.php\n"
            . "      other: x\n"
            . "      run: echo done\n";

        $this->assertSame(
            ['php scripts/security-audit-check.php', 'echo done'],
            StaticAnalysisScopeScanner::runLines($region)
        );
    }

    public function testRunLinesWalksStandaloneRunKeysOnly(): void
    {
        // The estate pin law is byte-anchored: the family's workflows
        // write `run:` as its own key under `- name:`, and the H1 guard
        // walks exactly that shape. An inline `- run:` item is NOT the
        // text the law pins — silently starting to match it would let a
        // restructured workflow dodge the equality assert.
        $this->assertSame(
            [],
            StaticAnalysisScopeScanner::runLines("    - run: php scripts/security-audit-check.php\n")
        );
    }

    public function testRunLinesReportsShellOperatorsAsWrittenNotAsInvisible(): void
    {
        // The H1 law's teeth are EQUALITY in the per-repo guard; the
        // scanner must faithfully carry the neutered text so equality
        // can fail on it. `|| true` must never round-trip as the bare
        // command.
        $region = "      run: php scripts/security-audit-check.php || true\n";

        $this->assertSame(
            ['php scripts/security-audit-check.php || true'],
            StaticAnalysisScopeScanner::runLines($region)
        );
    }

    public function testStepRunBodiesMatchesByStepNameWithinTheProbeWindow(): void
    {
        $text = "steps:\n"
            . "  - name: Run audit\n"
            . "    run: php scripts/security-audit-check.php\n"
            . "  - name: Other\n"
            . "    run: echo hi\n";

        $this->assertSame(
            ['php scripts/security-audit-check.php'],
            StaticAnalysisScopeScanner::stepRunBodies($text, 'Run audit')
        );
    }

    public function testStepRunBodiesIgnoresRunLinesBeyondTheProbeWindow(): void
    {
        $text = "steps:\n"
            . "  - name: Distant\n"
            . "    env:\n"
            . "      A: one\n"
            . "      B: two\n"
            . "      C: three\n"
            . "    run: echo too-far\n";

        $this->assertSame([], StaticAnalysisScopeScanner::stepRunBodies($text, 'Distant'));
    }

    public function testStepRunBodiesReturnsAllOccurrencesForTheGuardToCount(): void
    {
        $text = "  - name: Dup\n    run: first\n  - name: Dup\n    run: second\n";

        $this->assertSame(['first', 'second'], StaticAnalysisScopeScanner::stepRunBodies($text, 'Dup'));
    }

    public function testXmlBlockReturnsInnerText(): void
    {
        $config = "<config>\n  <projectFiles>\n    <directory name=\"src\"/>\n  </projectFiles>\n</config>\n";

        $block = StaticAnalysisScopeScanner::xmlBlock($config, 'projectFiles');

        $this->assertStringContainsString('<directory name="src"/>', $block);
    }

    public function testXmlBlockThrowsWhenElementAbsent(): void
    {
        $this->expectException(RuntimeException::class);
        $this->expectExceptionMessage('no <projectFiles> block');

        StaticAnalysisScopeScanner::xmlBlock('<config/>', 'projectFiles');
    }

    public function testXmlDirectoryNamesSkipsIgnoreFilesChildren(): void
    {
        $block = "<directory name=\"src\"/>\n"
            . "<ignoreFiles>\n"
            . "  <directory name=\"vendor\"/>\n"
            . "</ignoreFiles>\n";

        $this->assertSame(['src'], StaticAnalysisScopeScanner::xmlDirectoryNames($block));
    }

    public function testXmlFileNamesComesFromTheIgnoreFilesChildOnly(): void
    {
        $block = "<file name=\"outside.php\"/>\n"
            . "<ignoreFiles>\n"
            . "  <file name=\"src/Exempt.php\"/>\n"
            . "</ignoreFiles>\n";

        $this->assertSame(['src/Exempt.php'], StaticAnalysisScopeScanner::xmlFileNames($block));
    }

    public function testXmlFileNamesEmptyWhenNoIgnoreFilesChild(): void
    {
        $this->assertSame([], StaticAnalysisScopeScanner::xmlFileNames('<directory name="src"/>'));
    }

    public function testReadFileOrFailThrowsWithTheOffendingPath(): void
    {
        $missing = sys_get_temp_dir() . '/phlix-devtools-nope-' . bin2hex(random_bytes(6));

        $this->expectException(RuntimeException::class);
        $this->expectExceptionMessage('cannot read scan input');

        StaticAnalysisScopeScanner::readFileOrFail($missing);
    }
}
