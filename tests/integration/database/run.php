<?php
/**
 * Transactions, the session and the log of Protector on an installed, seeded site
 *
 * You may not change or alter any portion of this comment or credits
 * of supporting developers from this source code or any supporting source code
 * which is considered copyrighted (c) material of the original comment or credit authors.
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.
 *
 * @category  Tests
 * @package   core
 * @author    XOOPS Development Team
 * @copyright (c) 2000-2026 XOOPS Project (https://xoops.org)
 * @license   GNU GPL 2 (https://www.gnu.org/licenses/gpl-2.0.html)
 * @link      https://xoops.org
 * @since     2.8.0
 */
/** Storage engines and abandoned transactions, using only explicitly disposable database settings. */
declare(strict_types=1);

if (!getenv('XOOPS_2FA_TEST_DATABASE')) {
    echo "SKIP: set XOOPS_2FA_TEST_DATABASE to an explicitly disposable database.\n";
    exit(0);
}
require dirname(__DIR__) . '/site/InstalledSite.php';

/**
 * @throws RuntimeException when the condition is false
 */
function databaseCheck(bool $condition, string $message): void
{
    if (!$condition) {
        throw new RuntimeException($message);
    }
}

$site      = new InstalledSite('database');
$protector = [];
$exit      = 0;
try {
    $site->start([], true);
    $db     = $site->db();
    $prefix = $site->prefix;
    $count  = static fn (string $sql): int => (int) $db->query($sql)->fetch_row()[0];
    $groups = static fn (string $name): int => $count("SELECT COUNT(*) FROM `{$prefix}_groups` WHERE name='$name'");

    // The tables of Protector, from the file its installation uses.
    foreach (array_filter(array_map('trim', explode(';', (string) file_get_contents($site->source . '/xoops_lib/modules/protector/sql/mysql.sql')))) as $sql) {
        databaseCheck(preg_match('/^CREATE TABLE (\w+)/', $sql, $match) === 1, 'Unexpected statement in the SQL file of Protector');
        $protector[] = $table = $prefix . '_protector_' . $match[1];
        $db->query(preg_replace('/^CREATE TABLE \w+/', 'CREATE TABLE `' . $table . '`', $sql));
    }

    $like  = str_replace('_', '\\_', $prefix) . '%';
    $other = $db->execute_query("SELECT table_name, engine FROM information_schema.tables WHERE table_schema=DATABASE() AND table_name LIKE ? AND engine<>'InnoDB'", [$like])->fetch_all();
    databaseCheck([] === $other, 'Tables that are not InnoDB: ' . json_encode($other));
    echo "PASS: every table of a new site is InnoDB\n";

    // The copied site has no settings of the text sanitizer; that is no matter of this test.
    $problems = static fn (): array => array_values(array_filter($site->newProblems(), static fn (string $line): bool => !str_contains($line, 'textsanitizer')));

    file_put_contents($site->docroot . '/transaction-probe.php', <<<'PROBE'
        <?php
        require __DIR__ . '/mainfile.php';
        $op = (string) $_GET['op'];
        $_SESSION['probe'] = $op;
        if ('plain' === $op) {
            exit('plain');
        }
        $xoopsDB->exec('START TRANSACTION');
        $xoopsDB->exec('INSERT INTO ' . $xoopsDB->prefix('groups') . " (name, description, group_type) VALUES ('" . $op . "', '', '')") || exit('insert failed');
        if ('committed' === $op) {
            $xoopsDB->exec('COMMIT');
        }
        if ('fatal' === $op) {
            undefined_function_of_the_probe();
        }
        if (str_starts_with($op, 'attack')) {
            require_once XOOPS_PATH . '/modules/protector/class/protector.php';
            $protector = Protector::getInstance();
            $protector->_conf['log_level'] = 255;
            $protector->setConn($xoopsDB->conn);
            $_SERVER['HTTP_USER_AGENT'] = str_repeat('ä', 300);
            $protector->message = "Größe 漢字 \xFF end";
            $protector->output_log($op, 7, true);
            http_response_code(403);
            exit('Forbidden');
        }
        exit('left open');
        PROBE);

    $jar  = [];
    $page = $site->request('/transaction-probe.php?op=plain', $jar);
    databaseCheck('plain' === $page['body'] && 'plain' === ($site->session($jar)['probe'] ?? null), 'The probe page does not work: ' . $page['body']);

    $page = $site->request('/transaction-probe.php?op=committed', $jar);
    databaseCheck(1 === $groups('committed'), 'A committed row is missing: ' . $page['body']);
    echo "PASS: a committed transaction stays\n";

    $page = $site->request('/transaction-probe.php?op=abandoned', $jar);
    databaseCheck('left open' === $page['body'] && 0 === $groups('abandoned'), 'The row of an abandoned transaction was kept: ' . $page['body']);
    databaseCheck('abandoned' === ($site->session($jar)['probe'] ?? null), 'The session was lost together with the abandoned transaction');
    echo "PASS: an abandoned transaction is rolled back, and the session is saved\n";
    databaseCheck([] === ($found = $problems()), 'Errors: ' . implode("\n", $found));

    $site->request('/transaction-probe.php?op=fatal', $jar, null, 500);
    databaseCheck(0 === $groups('fatal'), 'The row of a transaction that a fatal error ended was kept');
    databaseCheck('fatal' === ($site->session($jar)['probe'] ?? null), 'The session was lost after a fatal error inside a transaction');
    $site->newProblems();
    echo "PASS: the same after a fatal error\n";

    $page = $site->request('/transaction-probe.php?op=attack', $jar);
    $rows = $db->query("SELECT type, uid, agent, description FROM `{$prefix}_protector_log`")->fetch_all(MYSQLI_ASSOC);
    databaseCheck(403 === $page['status'] && 0 === $groups('attack'), 'The refused request kept its row');
    databaseCheck(1 === count($rows) && 'attack' === $rows[0]['type'] && 7 === (int) $rows[0]['uid'], 'The log entry of Protector is missing: ' . json_encode($rows));
    databaseCheck('Größe 漢字 ? end' === $rows[0]['description'] && str_repeat('ä', 255) === $rows[0]['agent'], 'The log entry is damaged: ' . json_encode($rows));
    $site->request('/transaction-probe.php?op=attack', $jar);
    databaseCheck(1 === $count("SELECT COUNT(*) FROM `{$prefix}_protector_log`"), 'A repeated event was logged twice');
    databaseCheck([] === ($found = $problems()), 'Errors: ' . implode("\n", $found));
    echo "PASS: the log entry of Protector stays when the request is rolled back\n";

    $db->query("DROP TABLE `{$prefix}_protector_log`");
    $page = $site->request('/transaction-probe.php?op=attack_without_log', $jar);
    databaseCheck(403 === $page['status'] && 'Forbidden' === $page['body'] && 0 === $groups('attack_without_log'), 'A log that cannot be written changed the answer: ' . $page['status'] . ' ' . $page['body']);
    databaseCheck(str_contains($site->errorLog(), 'Protector could not write its log: '), 'The failed log entry was not reported');
    echo "PASS: a log that cannot be written does not change the answer\n";
} catch (Throwable $e) {
    $exit = 1;
    fwrite(STDERR, 'FAIL: ' . $e->getMessage() . "\n" . $site->serverLog() . "\n");
} finally {
    try {
        foreach ($protector as $table) {
            $site->db()->query('DROP TABLE IF EXISTS `' . $table . '`');
        }
    } finally {
        $site->stop();
    }
}
exit($exit);
