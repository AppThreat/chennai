<?php
// Gives inputs to the `fuzz` function of a harness, with nothing but PHP itself.
//
//   php driver.php HARNESS FILE...    each file once
//   phpdbg -qrr driver.php HARNESS --serve
//                                     the path of a file on each line of standard input, and the lines of
//                                     the code that it reached into the pipe CHENNAI_ANSWERS
//
// An exception that a reader throws is its answer to a damaged file. An `Error`, such as a TypeError or a
// call to a member of null, is not meant, unless the code itself throws it.

namespace Chennai;

const MARK = 'chennai-mark';

class CheckFailed extends \Exception
{
}

function say(string $text): void
{
    file_put_contents('php://stderr', $text . "\n");
}

/** @return list<array{string, string, int}> the function, the file and the line, the innermost first */
function stack_of(\Throwable $error): array
{
    $out = [];
    [$file, $line] = [$error->getFile(), $error->getLine()];
    foreach ($error->getTrace() as $frame) {
        $name = ($frame['class'] ?? '') . ($frame['type'] ?? '') . $frame['function'];
        // A function of PHP itself has no file, and the error is where it was called.
        if ($file !== __FILE__ && !str_starts_with($name, 'Chennai\\')) {
            $out[] = [str_replace(' ', '', $name), $file, $line];
        }
        [$file, $line] = [$frame['file'] ?? $file, $frame['line'] ?? $line];
        // What the driver did itself can come first, and it ends where the driver called the harness.
        if ($out && $file === __FILE__ || count($out) >= 40) {
            break;
        }
    }
    return $out;
}

function is_defect(\Throwable $error): bool
{
    if ($error instanceof CheckFailed) {
        return true;
    }
    if (!$error instanceof \Error || $error instanceof \ValueError || $error instanceof \ParseError) {
        return false;
    }
    if ($error instanceof \AssertionError || $error instanceof \UnhandledMatchError) {
        return true;
    }
    // An error that the code makes itself is its answer.
    $lines = @file($error->getFile()) ?: [];
    return !preg_match('/\bthrow\b/', $lines[$error->getLine() - 1] ?? '');
}

/** @param list<array{string, string, int}> $stack */
function report(string $first, array $stack): void
{
    $lines = ['Uncaught ' . substr(strtok($first, "\n"), 0, 400)];
    foreach ($stack as [$name, $file, $line]) {
        $lines[] = "    at $name ($file:$line)";
    }
    say(implode("\n", $lines) . "\n\nchennai driver");
}

/** What ran that only an input can have named. */
function ran(): ?CheckFailed
{
    if (@unlink('/tmp/.chennai/ran')) {
        return new CheckFailed('the input gets a command executed: the program ' . MARK . ' ran');
    }
    return null;
}

/** Sees each file and address that PHP is asked for, also by `include` and `file_get_contents`. */
final class Watch
{
    /** @var resource|null */
    public $context;
    /** @var resource|null */
    private $handle;
    public static ?CheckFailed $seen = null;

    public static function start(): void
    {
        foreach (['http', 'https', 'ftp', 'phar'] as $scheme) {
            if (in_array($scheme, stream_get_wrappers(), true) && $scheme !== 'phar') {
                stream_wrapper_unregister($scheme);
                stream_wrapper_register($scheme, self::class, STREAM_IS_URL);
            }
        }
        stream_wrapper_unregister('file');
        stream_wrapper_register('file', self::class);
    }

    private function plain(callable $work): mixed
    {
        stream_wrapper_restore('file');
        try {
            return $work();
        } finally {
            stream_wrapper_unregister('file');
            stream_wrapper_register('file', self::class);
        }
    }

    private static function look(string $path, string $what): void
    {
        if (self::$seen !== null || !str_contains($path, MARK)) {
            return;
        }
        $place = preg_match('#^[a-z]+://#i', $path) && !str_starts_with($path, 'file://') ? null : $path;
        if ($place !== null) {
            $parts = [];
            foreach (explode('/', str_starts_with($path, '/') ? $path : getcwd() . "/$path") as $part) {
                if ($part === '..') {
                    array_pop($parts);
                } elseif ($part !== '' && $part !== '.') {
                    $parts[] = $part;
                }
            }
            $place = '/' . implode('/', $parts) . '/';
            foreach (['/tmp/', '/work/src/', '/work/target/'] as $root) {
                if (str_starts_with($place, $root)) {
                    return;
                }
            }
        }
        foreach (debug_backtrace(DEBUG_BACKTRACE_IGNORE_ARGS) as $frame) {
            $file = $frame['file'] ?? '';
            if (str_starts_with($file, '/work/') && $file !== __FILE__) {
                // What a harness does itself, such as laying out files, is not done by the project.
                if (!str_starts_with($file, '/work/target/')) {
                    $short = json_encode(substr($path, 0, 120), JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE);
                    self::$seen = new CheckFailed($place === null
                        ? "the input names the host that is asked: $short"
                        : "the input gets a file outside of the project $what: $short");
                }
                return;
            }
        }
    }

    public function stream_open(string $path, string $mode, int $options, ?string &$opened): bool
    {
        self::look($path, strpbrk($mode, 'waxc+') ? 'changed' : 'read');
        if (preg_match('#^(https?|ftp)://#i', $path)) {
            return false;
        }
        $handle = $this->plain(fn () => $this->context ? @fopen($path, $mode, (bool) ($options & STREAM_USE_PATH), $this->context)
            : @fopen($path, $mode, (bool) ($options & STREAM_USE_PATH)));
        if ($handle === false && $options & STREAM_REPORT_ERRORS) {
            trigger_error("$path: failed to open stream: No such file or directory", E_USER_WARNING);
        }
        $this->handle = $handle ?: null;
        return $handle !== false;
    }

    public function stream_read(int $count): string|false
    {
        return fread($this->handle, $count);
    }

    public function stream_write(string $data): int
    {
        return (int) fwrite($this->handle, $data);
    }

    public function stream_eof(): bool
    {
        return feof($this->handle);
    }

    public function stream_tell(): int
    {
        return (int) ftell($this->handle);
    }

    public function stream_seek(int $offset, int $whence = SEEK_SET): bool
    {
        return fseek($this->handle, $offset, $whence) === 0;
    }

    public function stream_flush(): bool
    {
        return fflush($this->handle);
    }

    public function stream_close(): void
    {
        fclose($this->handle);
    }

    public function stream_stat(): array|false
    {
        return fstat($this->handle);
    }

    public function stream_lock(int $operation): bool
    {
        return $operation === 0 || flock($this->handle, $operation);
    }

    public function stream_truncate(int $size): bool
    {
        return ftruncate($this->handle, $size);
    }

    public function stream_set_option(int $option, int $one, ?int $two): bool
    {
        return false;
    }

    /** @return resource */
    public function stream_cast(int $as)
    {
        return $this->handle;
    }

    public function stream_metadata(string $path, int $option, mixed $value): bool
    {
        self::look($path, 'changed');
        return (bool) $this->plain(fn () => match ($option) {
            STREAM_META_TOUCH => touch($path, ...($value ?: [])),
            STREAM_META_ACCESS => chmod($path, $value),
            default => false,
        });
    }

    public function url_stat(string $path, int $flags): array|false
    {
        return $this->plain(fn () => $flags & STREAM_URL_STAT_LINK ? @lstat($path) : @stat($path));
    }

    public function unlink(string $path): bool
    {
        self::look($path, 'changed');
        return $this->plain(fn () => @unlink($path));
    }

    public function rename(string $from, string $to): bool
    {
        self::look($from, 'changed');
        self::look($to, 'changed');
        return $this->plain(fn () => @rename($from, $to));
    }

    public function mkdir(string $path, int $mode, int $options): bool
    {
        self::look($path, 'changed');
        return $this->plain(fn () => @mkdir($path, $mode, (bool) ($options & STREAM_MKDIR_RECURSIVE)));
    }

    public function rmdir(string $path, int $options): bool
    {
        self::look($path, 'changed');
        return $this->plain(fn () => @rmdir($path));
    }

    public function dir_opendir(string $path, int $options): bool
    {
        self::look($path, 'read');
        $handle = $this->plain(fn () => @opendir($path));
        $this->handle = $handle ?: null;
        return $handle !== false;
    }

    public function dir_readdir(): string|false
    {
        return readdir($this->handle);
    }

    public function dir_closedir(): bool
    {
        closedir($this->handle);
        return true;
    }

    public function dir_rewinddir(): bool
    {
        rewinddir($this->handle);
        return true;
    }
}

/** Returns the defect that an input shows, or null. */
function once(callable $fuzz, string $path, bool $tells): ?\Throwable
{
    $data = (string) file_get_contents($path);
    Watch::$seen = null;
    $found = null;
    // PHP then says itself where it is. In a search this is left to the one who waits for the answer.
    set_time_limit($tells ? (int) ceil((getenv('CHENNAI_INPUT_MS') ?: 2000) / 1000) : 600);
    try {
        $fuzz($data, $path);
    } catch (\Throwable $error) {
        if (is_defect($error)) {
            $found = $error;
        } elseif ($tells) {
            say('refused: ' . $error::class . ': ' . substr($error->getMessage(), 0, 300));
        }
    }
    return ran() ?? Watch::$seen ?? $found;
}

function load(string $harness): callable
{
    foreach (explode(':', getenv('CHENNAI_PATH') ?: '') as $folder) {
        if ($folder !== '' && is_file("$folder/vendor/autoload.php")) {
            require_once "$folder/vendor/autoload.php";
        }
    }
    $given = require $harness;
    if (is_callable($given)) {
        return $given;
    }
    if (function_exists('fuzz')) {
        return 'fuzz';
    }
    throw new \RuntimeException("$harness has no function 'fuzz'");
}

/** An error that ends PHP is told here, as nothing can catch it. */
function last_words(): void
{
    $error = error_get_last();
    if ($error === null || !in_array($error['type'], [E_ERROR, E_CORE_ERROR, E_COMPILE_ERROR], true)) {
        return;
    }
    $stack = [];
    foreach ($error['trace'] ?? [] as $n => $frame) {
        $name = ($frame['class'] ?? '') . ($frame['type'] ?? '') . $frame['function'];
        $at = $n === 0 ? $error : $error['trace'][$n - 1];
        if (!str_starts_with($name, 'Chennai\\')) {
            $stack[] = [str_replace(' ', '', $name), $at['file'] ?? '', $at['line'] ?? 0];
        }
    }
    $stack = $stack ?: [['', $error['file'], $error['line']]];
    if (str_starts_with($error['message'], 'Maximum execution time')) {
        say('Still running:');
        foreach (array_slice($stack, 0, 40) as [$name, $file, $line]) {
            say("    at $name ($file:$line)");
        }
        // Until it is ended, because that is how a hang is known.
        sleep(60);
        return;
    }
    if (str_starts_with($error['message'], 'Allowed memory size')) {
        report('MemoryError: ' . $error['message'], $stack);
    } else {
        report('Error: ' . $error['message'], $stack);
    }
}

function serve(string $harness): void
{
    $answers = fopen(getenv('CHENNAI_ANSWERS'), 'w');
    $answer = function (string ...$parts) use ($answers): void {
        fwrite($answers, implode("\t", array_map(fn ($p) => strtr($p, "\t\n", '  '), $parts)) . "\n");
        fflush($answers);
    };
    try {
        $fuzz = load($harness);
    } catch (\Throwable $error) {
        $answer('no ' . $error::class . ': ' . $error->getMessage());
        exit(3);
    }
    $sees = function_exists('phpdbg_start_oplog');
    $input = fopen('php://stdin', 'r');
    Watch::start();
    $answer('ready');
    while (($path = fgets($input)) !== false) {
        if ($sees) {
            \phpdbg_start_oplog();
        }
        $error = once($fuzz, rtrim($path, "\n"), false);
        $places = [];
        foreach ($sees ? (\phpdbg_end_oplog() ?? []) : [] as $file => $lines) {
            if ($file !== __FILE__ && str_starts_with($file, '/work/src/')) {
                foreach (array_keys($lines) as $line) {
                    $places[] = "$file:$line";
                }
            }
        }
        if ($error === null) {
            $answer('ok', ...$places);
        } else {
            $way = array_map(fn ($f) => "$f[0]:$f[2]", array_slice(stack_of($error), 0, 3));
            $answer('fail', $error::class . '|' . implode('|', $way ?: [$error->getMessage()]), ...$places);
        }
    }
}

/** For a harness that checks something itself. */
function check(bool $ok, string $what): void
{
    if (!$ok) {
        throw new CheckFailed($what);
    }
}

error_reporting(E_ALL);
ini_set('display_errors', '0');
ini_set('log_errors', '0');
ini_set('assert.exception', '1');
register_shutdown_function(last_words(...));
// So that a harness can call `check` as in every other language.
eval('function check($ok, $what) { \Chennai\check((bool) $ok, (string) $what); }');
$harness = $argv[1];
if (($argv[2] ?? '') === '--serve') {
    serve($harness);
    exit(0);
}
$fuzz = load($harness);
Watch::start();
foreach (array_slice($argv, 2) as $path) {
    say("Running: $path");
    $error = once($fuzz, $path, true);
    if ($error !== null) {
        report($error instanceof CheckFailed ? 'CHECK FAILED: ' . $error->getMessage() : $error::class . ': ' . $error->getMessage(), stack_of($error));
        exit(70);
    }
}
