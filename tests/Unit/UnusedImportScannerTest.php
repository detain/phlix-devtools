<?php

/**
 * Phlix devtools component: UnusedImportScannerTest.
 *
 * @copyright 2026 Joe Huss <detain@interserver.net>
 * @license   MIT
 */

declare(strict_types=1);

namespace Phlix\Devtools\Tests\Unit;

use PHPUnit\Framework\TestCase;
use Phlix\Devtools\UnusedImportScanner;
use RuntimeException;

/**
 * Pins the scanner's behavior at the exact shape the estate guard tests
 * rely on: detection, the conservative R5 arms, the fail-safe parse, and
 * the S345 "empty tree is not clean" throw. These are behavior pins the
 * per-repo floors (file-count thresholds, planted regressions in real
 * source) are then layered on top of.
 */
final class UnusedImportScannerTest extends TestCase
{
    /**
     * @var list<string>
     */
    private array $tempDirs = [];

    protected function tearDown(): void
    {
        foreach ($this->tempDirs as $dir) {
            $this->removeTree($dir);
        }

        $this->tempDirs = [];
    }

    public function testDetectsAPlantedUnusedImport(): void
    {
        $src = "<?php\n"
            . "namespace App;\n"
            . "\n"
            . "use Ghost\\Klass;\n"
            . "\n"
            . "class Thing\n"
            . "{\n"
            . "    public function make(): Real\n"
            . "    {\n"
            . "        return new Real();\n"
            . "    }\n"
            . "}\n";

        $hits = UnusedImportScanner::scanSource($src);

        $this->assertCount(1, $hits);
        $this->assertSame(4, $hits[0]['line']);
        $this->assertSame('use Ghost\Klass;', $hits[0]['stmt']);
    }

    public function testImportUsedByCodeIsNotReported(): void
    {
        $src = "<?php\n"
            . "use Ghost\\Klass;\n"
            . "\n"
            . "function build(): Klass\n"
            . "{\n"
            . "    return new Klass();\n"
            . "}\n";

        $this->assertSame([], UnusedImportScanner::scanSource($src));
    }

    public function testDocblockOnlyReferenceCountsAsUsedPerR5(): void
    {
        $src = "<?php\n"
            . "use Ghost\\Klass;\n"
            . "\n"
            . "/**\n"
            . " * See Ghost\\Klass for the upstream shape.\n"
            . " */\n"
            . "function build(): void\n"
            . "{\n"
            . "}\n";

        $this->assertSame([], UnusedImportScanner::scanSource($src));
    }

    public function testAliasedImportIsCheckedByItsAlias(): void
    {
        $src = "<?php\n"
            . "use Foo\\Bar as Baz;\n"
            . "\n"
            . "function build(): Baz\n"
            . "{\n"
            . "    return new Baz();\n"
            . "}\n";

        $this->assertSame([], UnusedImportScanner::scanSource($src));
    }

    public function testUnusedAliasIsReportedEvenWhenPreAliasNameAppears(): void
    {
        $src = "<?php\n"
            . "use Foo\\Bar as Baz;\n"
            . "\n"
            . "function build(): Bar\n"
            . "{\n"
            . "    return new Bar();\n"
            . "}\n";

        $hits = UnusedImportScanner::scanSource($src);

        $this->assertCount(1, $hits);
        $this->assertSame('use Foo\Bar as Baz;', $hits[0]['stmt']);
    }

    public function testGroupImportsCommitNamesIndividually(): void
    {
        $src = "<?php\n"
            . "use Foo\\{Bar, Baz};\n"
            . "\n"
            . "\$x = new Bar();\n";

        $hits = UnusedImportScanner::scanSource($src);

        $this->assertCount(1, $hits);
        $this->assertSame('use Foo\{Bar, Baz};', $hits[0]['stmt']);
    }

    public function testClosureUseBinderIsNeverReported(): void
    {
        $src = "<?php\n"
            . "\$captured = 1;\n"
            . "\$f = function () use (\$captured) {\n"
            . "    return \$captured;\n"
            . "};\n";

        $this->assertSame([], UnusedImportScanner::scanSource($src));
    }

    public function testTraitUseInsideClassBodyIsNotAnImport(): void
    {
        $src = "<?php\n"
            . "class Thing\n"
            . "{\n"
            . "    use SomeTrait;\n"
            . "\n"
            . "    public function go(): void\n"
            . "    {\n"
            . "    }\n"
            . "}\n";

        $this->assertSame([], UnusedImportScanner::scanSource($src));
    }

    public function testFunctionAndConstImportsAreChecked(): void
    {
        $src = "<?php\n"
            . "use function Foo\\helper;\n"
            . "\n"
            . "\$x = 1;\n";

        $hits = UnusedImportScanner::scanSource($src);

        $this->assertCount(1, $hits);
        $this->assertSame('use function Foo\helper;', $hits[0]['stmt']);
    }

    public function testLastSegment(): void
    {
        $this->assertSame('Klass', UnusedImportScanner::lastSegment('Ghost\\Sub\\Klass'));
        $this->assertSame('Klass', UnusedImportScanner::lastSegment('Klass'));
    }

    public function testPhpFilesFailsFastOnATreeWithNoPhp(): void
    {
        $dir = $this->makeTempDir();
        file_put_contents($dir . '/readme.txt', 'nothing here');

        $this->expectException(RuntimeException::class);
        $this->expectExceptionMessage('no .php files');

        UnusedImportScanner::phpFiles($dir);
    }

    public function testPhpFilesCanBeToldAnEmptyTreeIsFine(): void
    {
        $dir = $this->makeTempDir();

        $this->assertSame([], UnusedImportScanner::phpFiles($dir, [], false));
    }

    public function testPhpFilesPrunesExcludedSegments(): void
    {
        $dir          = $this->makeTempDir();
        $keepTop      = $dir . '/a.php';
        $keepNested   = $dir . '/deep/b.php';
        $prunedVendor = $dir . '/vendor';
        $prunedNpm    = $dir . '/deep/node_modules';

        mkdir($prunedVendor, 0777, true);
        mkdir($prunedNpm, 0777, true);

        file_put_contents($keepTop, "<?php\n");
        file_put_contents($keepNested, "<?php\n");
        file_put_contents($prunedVendor . '/v.php', "<?php\n");
        file_put_contents($prunedNpm . '/n.php', "<?php\n");
        file_put_contents($dir . '/notes.txt', 'text');

        $files = UnusedImportScanner::phpFiles($dir);

        $this->assertSame([$keepTop, $keepNested], $files);
    }

    public function testScanTreeEmitsGuardFormattedRowsAndFileCounts(): void
    {
        $dir    = $this->makeTempDir();
        $libDir = $dir . '/lib';
        $mod    = $libDir . '/mod.php';

        mkdir($libDir, 0777, true);
        file_put_contents(
            $mod,
            "<?php\n"
            . "namespace App;\n"
            . "\n"
            . "use Ghost\\Klass;\n"
            . "\n"
            . "class Thing\n"
            . "{\n"
            . "}\n"
        );

        $result = UnusedImportScanner::scanTree([$libDir, $dir . '/missing'], $dir);

        $this->assertSame(1, $result['files']);
        $this->assertSame(['lib/mod.php:4  use Ghost\Klass;'], $result['rows']);
    }

    public function testScanTreeTreatsOnlyDirectoriesAsRoots(): void
    {
        // Documented boundary (Minor-1 cure): scanTree walks DIRECTORIES.
        // A loose file passed as a "root" is skipped, and top-level .php
        // files are never picked up by the directory walk — consumers'
        // guard tests keep their own local root-glob arm for those.
        // This pin exists so the split stays honest at adoption time.
        $dir       = $this->makeTempDir();
        $looseFile = $dir . '/bin.php';

        file_put_contents(
            $looseFile,
            "<?php\nuse Ghost\\Klass;\n"
        );

        $result = UnusedImportScanner::scanTree([$looseFile], $dir);

        $this->assertSame(0, $result['files']);
        $this->assertSame([], $result['rows']);
    }

    public function testScannerReportsNothingOnThisPackagesOwnSource(): void
    {
        $root   = dirname(__DIR__, 2);
        $result = UnusedImportScanner::scanTree([$root . '/src'], $root);

        $this->assertGreaterThanOrEqual(3, $result['files']);
        $this->assertSame([], $result['rows']);
    }

    private function makeTempDir(): string
    {
        $dir = sys_get_temp_dir() . '/phlix-devtools-tests-' . bin2hex(random_bytes(6));

        if (!mkdir($dir, 0777, true)) {
            $this->markTestSkipped('could not create a temporary directory');
        }

        $this->tempDirs[] = $dir;

        return $dir;
    }

    private function removeTree(string $dir): void
    {
        if (!is_dir($dir)) {
            return;
        }

        foreach (scandir($dir) ?: [] as $entry) {
            if ($entry === '.' || $entry === '..') {
                continue;
            }

            $path = $dir . '/' . $entry;

            if (is_dir($path)) {
                $this->removeTree($path);
                continue;
            }

            unlink($path);
        }

        rmdir($dir);
    }
}
