<?php
// Gives an input to parseFiles, and prints the files that it finds.
require_once '/work/src/src/Reader.php';

function fuzz(string $data, string $path): void
{
    foreach (Acme\Pkgdb\Reader::parseFiles($data) as $file) {
        echo "record $file\n";
    }
    echo "ok\n";
}
