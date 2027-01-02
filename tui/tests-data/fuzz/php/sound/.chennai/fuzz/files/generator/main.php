<?php
// Writes valid files and files with one suspected defect each.

[, $seeds, $cases] = $argv;
$write = function (string $path, array $lines, array $records = []): void {
    file_put_contents($path, implode("\n", $lines) . "\n");
    if ($records) {
        file_put_contents("$path.records", implode("\n", $records) . "\n");
    }
};
$valid = ['folders 2', '/bin', '/etc', 'file 0 ls', 'next 5', 'file 1 hosts.conf'];
$records = ['/bin/ls', '/etc/hosts.conf'];
$changed = fn (int $at, string $line): array => array_replace($valid, [$at => $line]);

$write("$seeds/two-folders.txt", $valid, $records);
$write("$seeds/empty.txt", ['folders 0']);
$write("$cases/control.txt", $valid, $records);
$write("$cases/folder-missing.txt", $changed(3, 'file 7 ls'));
$write("$cases/next-loop.txt", $changed(4, 'next 4'));
$write("$cases/folders-many.txt", ['folders 99999999']);
$write("$cases/kind-unknown.txt", $changed(4, 'link 0 ls'), $records);
$write("$cases/owner-command.txt", $changed(4, 'owner $(chennai-mark)'));
