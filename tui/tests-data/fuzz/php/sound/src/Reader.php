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
        if ($size > count($lines) - 1) {
            throw new \InvalidArgumentException('the list of folders ends early');
        }
        $folders = array_slice($lines, 1, $size);
        $files = [];
        $at = $size + 1;
        while ($at < count($lines)) {
            [$kind, $rest] = array_pad(explode(' ', $lines[$at], 2), 2, '');
            $at++;
            if ($kind === 'file') {
                [$index, $name] = array_pad(explode(' ', $rest, 2), 2, '');
                if (!preg_match('/^[0-9]{1,9}$/D', $index) || (int) $index >= $size) {
                    throw new \InvalidArgumentException("there is no folder $index");
                }
                $index = (int) $index;
                $files[] = self::join($folders[$index] ?? null, $name);
            } elseif ($kind === 'next') {
                // Only forward, so that it ends.
                if (!preg_match('/^[0-9]{1,9}$/D', $rest) || (int) $rest < $at) {
                    throw new \InvalidArgumentException("$rest is no line after this one");
                }
                $at = (int) $rest;
            } elseif ($kind === 'owner') {
                if (!preg_match('/^[a-z]+$/D', $rest)) {
                    throw new \InvalidArgumentException("$rest is no name");
                }
            } elseif ($kind !== '') {
                throw new \InvalidArgumentException("the kind $kind is unknown");
            }
        }
        return $files;
    }

    private static function join(string $folder, string $name): string
    {
        return "$folder/$name";
    }
}
