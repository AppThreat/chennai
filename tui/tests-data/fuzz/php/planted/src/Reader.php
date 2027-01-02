<?php
// Reads the list of files of a package.

namespace Acme\Pkgdb;

final class Reader
{
    /** Returns the files that are listed in `$text`. */
    public static function parseFiles(string $text): array
    {
        $lines = explode("\n", $text);
        if (!preg_match('/^folders ([0-9]{1,10})$/D', $lines[0], $count)) {
            throw new \InvalidArgumentException('not a package list');
        }
        $size = (int) $count[1];
        $folders = array_fill(0, $size, '');
        for ($n = 0; $n < $size && $n + 1 < count($lines); $n++) {
            $folders[$n] = $lines[$n + 1];
        }
        $files = [];
        $at = $size + 1;
        while ($at < count($lines)) {
            [$kind, $rest] = array_pad(explode(' ', $lines[$at], 2), 2, '');
            $at++;
            if ($kind === 'file') {
                [$index, $name] = array_pad(explode(' ', $rest, 2), 2, '');
                $files[] = self::join($folders[$index] ?? null, $name);
            } elseif ($kind === 'next') {
                $at = (int) $rest;
            } elseif ($kind === 'owner') {
                shell_exec("id -u $rest 2> /dev/null");
            } elseif ($kind !== '') {
                return $files;
            }
        }
        return $files;
    }

    private static function join(string $folder, string $name): string
    {
        return "$folder/$name";
    }
}
