<?php

declare(strict_types=1);

use PHPUnit\Framework\Attributes\CoversFunction;
use PHPUnit\Framework\TestCase;

/**
 * pfb_ip_dedup_family_hold() when its own steps fail: an add file that cannot be written whole, and a table whose
 * entries cannot be read back.
 *
 * A table whose add was not taken whole is short of its alias file. It must hold its family back this pass and stay
 * marked short (an open apply entry) for the next one, as a refused add does. A held table whose entries cannot be
 * read back must still get an alias file that keeps its previous entries, since a filter reload loads that file.
 */
#[CoversFunction('pfb_ip_dedup_family_hold')]
final class AliasDedupFamilyHoldTest extends TestCase
{
	private const FIRST  = 'pfB_First_v4';
	private const SECOND = 'pfB_Second_v4';

	private string $tmp;
	private string $pfctl;

	/** @var array<string, mixed> */
	private array $saved = [];

	protected function setUp(): void
	{
		$this->tmp = sys_get_temp_dir() . '/pfb_dedup_hold_' . getmypid() . '_' . uniqid();
		$this->assertTrue(mkdir("{$this->tmp}/aliases", 0777, TRUE));
		foreach (['dbdir', 'runlog', 'runlog_active'] as $k) {
			$this->saved[$k] = array_key_exists($k, $GLOBALS['pfb'] ?? []) ? $GLOBALS['pfb'][$k] : FALSE;
		}
		unset($GLOBALS['pfb']['runlog'], $GLOBALS['pfb']['runlog_active']);
		$GLOBALS['pfb']['dbdir'] = $this->tmp;
		@mkdir($GLOBALS['pfb']['logdir'], 0777, TRUE);

		// pf: every add is taken but one to the table named in the "refuse" file; a show of the table named in the "noshow" file fails, any other show prints its adds.
		$this->pfctl = "{$this->tmp}/pfctl.sh";
		file_put_contents($this->pfctl, <<<SH
#!/bin/sh
D='{$this->tmp}'
table=''; op=''; file=''
while [ "\$#" -gt 0 ]; do
    case "\$1" in
        -t) table="\$2"; shift 2 ;;
        -T) op="\$2"; shift 2 ;;
        -f) file="\$2"; shift 2 ;;
        *)  shift ;;
    esac
done
case "\$op" in
    add)  if [ "\$(cat "\$D/refuse" 2>/dev/null)" = "\$table" ]; then echo 'pfctl: Cannot allocate memory.' >&2; exit 1; fi
          cat "\$file" >> "\$D/table_\$table"; exit 0 ;;
    show) if [ "\$(cat "\$D/noshow" 2>/dev/null)" = "\$table" ]; then echo 'pfctl: Operation not permitted.' >&2; exit 1; fi
          sed 's/^/   /' "\$D/table_\$table" 2>/dev/null; exit 0 ;;
esac
exit 0
SH
		);
		$this->assertTrue(chmod($this->pfctl, 0755));
		file_put_contents("{$this->tmp}/aliases/" . self::FIRST . '.txt', "198.51.100.0/24\n");
		file_put_contents("{$this->tmp}/aliases/" . self::SECOND . '.txt', "127.1.7.7\n");
	}

	protected function tearDown(): void
	{
		foreach ($this->saved as $k => $prev) {
			if ($prev === FALSE) {
				unset($GLOBALS['pfb'][$k]);
			} else {
				$GLOBALS['pfb'][$k] = $prev;
			}
		}
		foreach (['aliases', ''] as $d) {
			foreach (glob("{$this->tmp}/{$d}/{,.}*", GLOB_BRACE) ?: [] as $f) {
				if (is_file($f)) {
					unlink($f);
				}
			}
		}
		rmdir("{$this->tmp}/aliases");
		rmdir($this->tmp);
	}

	private function applyOpen(string $alias): bool
	{
		foreach (pfb_sync_status_list_open($this->tmp, 'ip') as $entry) {
			if ($entry['item'] === $alias && $entry['stage'] === 'apply') {
				return TRUE;
			}
		}
		return FALSE;
	}

	/** @param callable(string, string): (int|false)|null $write */
	private function hold(?callable $write = NULL): array
	{
		return pfb_ip_dedup_family_hold(
			$this->pfctl,
			"{$this->tmp}/aliases",
			$this->tmp,
			[self::FIRST, self::SECOND],
			[self::FIRST => '_v4', self::SECOND => '_v4'],
			[self::FIRST => ['203.0.113.94'], self::SECOND => ['198.51.100.9']],
			NULL,
			$write
		);
	}

	public function testAnAddFileWrittenShortHoldsTheFamilyAndMarksTheTableShort(): void
	{
		// Only the first table's add file comes out short.
		$write = static fn (string $path, string $data): int|false => str_contains($data, '198.51.100.0/24')
		    ? (int) @file_put_contents($path, substr($data, 0, 4)) : @file_put_contents($path, $data);

		$held = $this->hold($write);

		$this->assertSame([self::FIRST => TRUE, self::SECOND => TRUE], $held, 'a table short of its add holds its family back');
		$this->assertTrue($this->applyOpen(self::FIRST), 'the table stays marked short for the next pass');
		$this->assertFileDoesNotExist("{$this->tmp}/table_" . self::FIRST, 'a short add file is never handed to pf');
	}

	public function testAHeldTableWhoseEntriesCannotBeReadKeepsItsPreviousEntriesInItsAliasFile(): void
	{
		// The first table's add is refused by an open entry elsewhere: hold the family through a short table outside the pass.
		pfb_sync_status_open('ip', 'pfB_Third_v4', 'apply', 'earlier pass refused', $this->tmp);
		file_put_contents("{$this->tmp}/noshow", self::SECOND);

		$held = pfb_ip_dedup_family_hold(
			$this->pfctl,
			"{$this->tmp}/aliases",
			$this->tmp,
			[self::FIRST, self::SECOND],
			[self::FIRST => '_v4', self::SECOND => '_v4', 'pfB_Third_v4' => '_v4'],
			[self::FIRST => ['203.0.113.94'], self::SECOND => ['198.51.100.9']]
		);

		$this->assertArrayHasKey(self::SECOND, $held);
		$this->assertSame(['127.1.7.7', '198.51.100.9'], pfb_canonical_alias_set((string) file_get_contents("{$this->tmp}/aliases/" . self::SECOND . '.txt')),
		    'the alias file keeps the previous entries beside the new ones, for the filter reload');
	}

	public function testARefusedTableWhoseEntriesCannotBeReadKeepsItsPreviousSetInItsAliasFile(): void
	{
		file_put_contents("{$this->tmp}/refuse", self::FIRST);
		file_put_contents("{$this->tmp}/noshow", self::FIRST);

		$held = $this->hold();

		$this->assertSame([self::FIRST => TRUE, self::SECOND => TRUE], $held);
		$this->assertSame(['203.0.113.94'], pfb_canonical_alias_set((string) file_get_contents("{$this->tmp}/aliases/" . self::FIRST . '.txt')),
		    'its table kept its previous set, so the apply retry must load that set, not the refused one');
	}
}
