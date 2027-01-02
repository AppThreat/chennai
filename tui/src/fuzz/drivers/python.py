# Gives inputs to the `fuzz` function of a harness, with nothing but the library of Python.
#
#   python driver.py HARNESS FILE...    each file once
#   python driver.py HARNESS --serve    the path of a file on each line of standard input, and the lines of
#                                       the code that it reached into the pipe CHENNAI_ANSWERS
#
# An error that a reader raises is its answer to a damaged file. A TypeError, an IndexError and the like
# are not meant, unless the code itself raises them, and so is what an input must not do: run a command or
# give an option to one, or name a file outside of the project, a host or the code to run.

import builtins
import contextlib
import errno
import faulthandler
import importlib.util
import linecache
import os
import signal
import struct
import sys
import types

MARK = "chennai-mark"
DRIVER = os.path.abspath(__file__)
ROOTS = ("/tmp", "/work/src", "/work/target", "/proc", "/dev")
DEFECTS = (
    TypeError, AttributeError, IndexError, KeyError, NameError, ZeroDivisionError, OverflowError,
    RecursionError, AssertionError, MemoryError, SystemError,
)


class CheckFailed(Exception):
    pass


def check(ok, what):
    """For a harness that checks something itself."""
    if not ok:
        raise CheckFailed(what)


def say(text):
    sys.stderr.write(text + "\n")
    sys.stderr.flush()


# What an input must not do. An audit hook cannot be removed, and no code of the project gets past it.
seen = []
quiet = False


def short(value):
    text = value.decode("utf-8", "replace") if isinstance(value, bytes) else str(value)
    return '"' + text[:120].replace("\n", "\\n") + '"'


def text_of(value):
    try:
        value = os.fspath(value)
    except TypeError:
        return ""
    return value.decode("utf-8", "replace") if isinstance(value, bytes) else value


def outside(path):
    path = text_of(path)
    if MARK not in path:
        return False
    at = os.path.abspath(path)
    return not any(at == root or at.startswith(root + "/") for root in ROOTS)


def by_harness():
    """What a harness does itself, such as laying out the files of an input, is not done by the project."""
    frame = sys._getframe(2)
    while frame:
        name = frame.f_code.co_filename
        if name.startswith("/work/") and name != DRIVER:
            return name.startswith("/work/target/")
        frame = frame.f_back
    return True


def watch(event, args):
    global quiet
    if quiet or seen:
        return
    found = None
    if event == "open":
        path, mode, _flags = args
        if not isinstance(path, int) and outside(path):
            what = "changed" if isinstance(mode, str) and any(c in mode for c in "wax+") else "read"
            found = f"the input gets a file outside of the project {what}: {short(path)}"
    elif event in ("os.remove", "os.rename", "os.mkdir", "os.rmdir", "os.symlink", "os.link", "shutil.rmtree", "shutil.copyfile", "shutil.move"):
        path = next((a for a in args if outside(a)), None)
        if path is not None:
            found = f"the input gets a file outside of the project changed: {short(path)}"
    elif event == "subprocess.Popen":
        program, given = args[0], args[1]
        given = [given] if isinstance(given, (str, bytes)) else [text_of(a) for a in given]
        if len(given) > 2 and os.path.basename(text_of(given[0])) in ("sh", "bash") and given[1] == "-c":
            return
        if MARK in os.path.basename(text_of(program)) or MARK in os.path.basename(text_of(given[0]).split(" ")[0]):
            found = f"the input names the program that is started: {short(program)}"
        else:
            end = given.index("--") if "--" in given else len(given)
            option = next((a for a in given[1:end] if a.startswith("--" + MARK)), None)
            if option:
                found = f"the input gives an option to the program {short(program)}: {short(option)}"
    elif event in ("socket.getaddrinfo", "socket.gethostbyname", "socket.connect", "urllib.Request"):
        if any(MARK in str(a) for a in args[:2]):
            found = f"the input names the host that is asked: {short(args[0] if event != 'socket.connect' else args[1])}"
    elif event == "exec" and getattr(args[0], "co_filename", "")[:1] == "<":
        if any(MARK in str(c) for c in args[0].co_names + args[0].co_consts):
            found = "the input is run as code"
    if found and not by_harness():
        error = CheckFailed(found)
        error.stack = frames_of(sys._getframe(1))
        seen.append(error)


def ran():
    """Whether the program that only an input can name was run, or its file written."""
    try:
        os.remove("/tmp/.chennai/ran")
        return CheckFailed("the input gets a command executed: the program chennai-mark ran")
    except OSError:
        return None


# ---------------------------------------------------------------------------
# What an error is
# ---------------------------------------------------------------------------


def frames_of(frame):
    out = []
    while frame and len(out) < 40:
        code = frame.f_code
        if code.co_filename != DRIVER and not code.co_filename.startswith("<frozen"):
            out.append((getattr(code, "co_qualname", code.co_name), code.co_filename, frame.f_lineno))
        frame = frame.f_back
    return out


def stack_of(error):
    given = getattr(error, "stack", None)
    if given is not None:
        return given
    out, trace = [], error.__traceback__
    while trace:
        code = trace.tb_frame.f_code
        if code.co_filename != DRIVER:
            out.append((getattr(code, "co_qualname", code.co_name), code.co_filename, trace.tb_lineno))
        trace = trace.tb_next
    out.reverse()
    return out[:40]


def full_disk(error):
    """The write that went past a limit of the container, also where the reader made another error of it."""
    for _ in range(8):
        if isinstance(error, OSError) and error.errno in (errno.EFBIG, errno.ENOSPC):
            return error
        error = getattr(error, "__cause__", None) or getattr(error, "__context__", None)
    return None


def is_defect(error):
    if isinstance(error, CheckFailed):
        return True
    if not isinstance(error, DEFECTS):
        return False
    if isinstance(error, (AssertionError, RecursionError, MemoryError)):
        return True
    stack = stack_of(error)
    # An error that the code makes itself is its answer.
    return not stack or "raise " not in linecache.getline(stack[0][1], stack[0][2])


def report(error):
    if isinstance(error, CheckFailed):
        first = f"CHECK FAILED: {error}"
    else:
        first = f"{type(error).__name__}: {error}"
    lines = ["Uncaught " + first.split("\n")[0][:400]]
    lines += [f"    at {name} ({file}:{line})" for name, file, line in stack_of(error)]
    say("\n".join(lines) + "\n\nchennai driver")


class DataProvider:
    """Takes an input apart as the FuzzedDataProvider of Atheris does: numbers from its end, texts from its front."""

    def __init__(self, data):
        self.data = bytes(data)

    def remaining_bytes(self):
        return len(self.data)

    def ConsumeBytes(self, count):
        taken, self.data = self.data[: max(0, count)], self.data[max(0, count) :]
        return taken

    def ConsumeUInt(self, count):
        count = min(count, len(self.data))
        taken, self.data = self.data[len(self.data) - count :], self.data[: len(self.data) - count]
        return int.from_bytes(taken, "little")

    def ConsumeInt(self, count):
        number = self.ConsumeUInt(count)
        return number - (1 << 8 * count) if count and number >> (8 * count - 1) else number

    def ConsumeIntInRange(self, low, high):
        return low + self.ConsumeUInt(((high - low).bit_length() + 7) // 8) % (high - low + 1)

    def ConsumeIntList(self, count, size):
        return [self.ConsumeInt(size) for _ in range(count)]

    def ConsumeIntListInRange(self, count, low, high):
        return [self.ConsumeIntInRange(low, high) for _ in range(count)]

    def ConsumeBool(self):
        return bool(self.ConsumeUInt(1) & 1)

    def ConsumeProbability(self):
        return self.ConsumeUInt(4) / 0xFFFFFFFF

    def ConsumeFloat(self):
        return struct.unpack("<d", self.ConsumeBytes(8).ljust(8, b"\0"))[0]

    ConsumeRegularFloat = ConsumeProbability

    def ConsumeFloatInRange(self, low, high):
        return low + (high - low) * self.ConsumeProbability()

    def ConsumeUnicode(self, count):
        return self.ConsumeBytes(count).decode("utf-8", "surrogateescape")

    def ConsumeUnicodeNoSurrogates(self, count):
        return self.ConsumeBytes(count).decode("utf-8", "replace")

    ConsumeString = ConsumeUnicodeNoSurrogates

    def PickValueInList(self, values):
        return values[self.ConsumeIntInRange(0, len(values) - 1)]


def atheris():
    """Stands in for Atheris, so that its tests run here: it keeps the function that they give it."""
    module = types.ModuleType("atheris")
    module.given = None

    def setup(args, function, *_, **__):
        module.given = function
        return args

    module.Setup = setup
    module.Fuzz = lambda: None
    module.FuzzedDataProvider = DataProvider
    module.instrument_imports = lambda *_, **__: contextlib.nullcontext()
    module.instrument_func = lambda function: function
    module.instrument_all = lambda *_, **__: None
    module.enabled_hooks = set()
    sys.modules.setdefault("atheris", module)
    return module


def load(harness):
    sys.path[:0] = [p for p in os.environ.get("CHENNAI_PATH", "").split(":") if p]
    sys.path.insert(0, os.path.dirname(harness))
    spec = importlib.util.spec_from_file_location("chennai_harness", harness)
    module = importlib.util.module_from_spec(spec)
    stands_in = atheris()
    sys.modules["chennai_harness"] = module
    spec.loader.exec_module(module)
    for name in ("fuzz", "TestOneInput", "test_one_input"):
        function = getattr(module, name, None)
        if callable(function):
            if name == "fuzz":
                return function
            return lambda data, _path: function(data)
    # A test of Atheris names its function only when it is run as a program.
    if stands_in.given is None and "atheris" in vars(module):
        for name in ("main", "fuzz_main"):
            if callable(getattr(module, name, None)):
                getattr(module, name)()
    if stands_in.given:
        return lambda data, path: stands_in.given(data)
    raise SystemExit(f"{harness} has no function 'fuzz'")


def once(fuzz, path, tells):
    """Returns the defect that the input shows, or None."""
    global quiet
    quiet = True
    with open(path, "rb") as file:
        data = file.read()
    quiet = False
    found = None
    try:
        fuzz(data, path)
    except SystemExit as error:
        if tells and error.code:
            say(f"refused: it ended with status {error.code}")
    except KeyboardInterrupt:
        raise
    except BaseException as error:
        if full := full_disk(error):
            found = full
        elif is_defect(error):
            found = error
        elif tells:
            say(f"refused: {type(error).__name__}: {str(error)[:300]}")
    found = ran() or (seen.pop() if seen else None) or found
    seen.clear()
    return found


# ---------------------------------------------------------------------------
# Which code an input reaches
# ---------------------------------------------------------------------------


def start_coverage(places):
    """Each line is told once, so that the code runs as fast as ever after that."""
    own = {}

    def is_own(code):
        name = code.co_filename
        if name not in own:
            own[name] = name.startswith(("/work/src/", "/work/packages/"))
        return own[name]

    if hasattr(sys, "monitoring"):
        monitoring = sys.monitoring
        tool, events = monitoring.COVERAGE_ID, monitoring.events
        monitoring.use_tool_id(tool, "chennai")

        def line(code, number):
            if is_own(code):
                places.append(f"{code.co_filename}:{number}")
            return monitoring.DISABLE

        def jump(code, start, end):
            if is_own(code):
                places.append(f"{code.co_filename}:{code.co_firstlineno}:{start}-{end}")
            return monitoring.DISABLE

        monitoring.register_callback(tool, events.LINE, line)
        wanted = events.LINE
        # Both ways of a condition count, and since Python 3.14 each can be told by itself.
        if hasattr(events, "BRANCH_LEFT"):
            monitoring.register_callback(tool, events.BRANCH_LEFT, jump)
            monitoring.register_callback(tool, events.BRANCH_RIGHT, jump)
            wanted |= events.BRANCH_LEFT | events.BRANCH_RIGHT
        monitoring.set_events(tool, wanted)
        return

    known = set()

    def trace(frame, event, _arg):
        if not is_own(frame.f_code):
            return None
        if event == "line":
            place = f"{frame.f_code.co_filename}:{frame.f_lineno}"
            if place not in known:
                known.add(place)
                places.append(place)
        return trace

    sys.settrace(trace)


def serve(harness):
    answers = open(os.environ["CHENNAI_ANSWERS"], "w", buffering=1, encoding="utf-8", errors="replace")
    places = []

    def answer(*parts):
        answers.write("\t".join(str(p).replace("\t", " ").replace("\n", " ") for p in parts) + "\n")
        answers.flush()

    try:
        fuzz = load(harness)
    except BaseException as error:
        answer(f"no {type(error).__name__}: {error}")
        raise
    start_coverage(places)
    answer("ready")
    for line in sys.stdin:
        places.clear()
        error = once(fuzz, line.rstrip("\n"), False)
        reached = list(dict.fromkeys(places))
        if error is None:
            answer("ok", *reached)
        else:
            way = [f"{name}:{number}" for name, _file, number in stack_of(error)[:3]]
            answer("fail", type(error).__name__ + "|" + "|".join(way or [str(error)]), *reached)


def main():
    builtins.check = check
    harness, rest = sys.argv[1], sys.argv[2:]
    faulthandler.enable()
    # It says where the program is, also in a regular expression, which holds up everything else.
    faulthandler.register(signal.SIGQUIT, all_threads=False)
    sys.addaudithook(watch)
    if rest[:1] == ["--serve"]:
        serve(harness)
        return
    fuzz = load(harness)
    for path in rest:
        say(f"Running: {path}")
        error = once(fuzz, path, True)
        sys.stdout.flush()
        if error is not None:
            report(error)
            os._exit(70)


if __name__ == "__main__":
    main()
