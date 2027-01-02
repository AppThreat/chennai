// Gives inputs to the method `fuzz` of a harness in Java, Kotlin or Scala, with nothing but the JDK.
//
//   java Driver.java CLASSES FILE...     each file once
//   java Driver.java CLASSES --serve     the path of a file on each line of standard input, and the
//                                             branches that it reached into the pipe CHENNAI_ANSWERS
//
// An exception that a reader throws is its answer to a damaged file. A NullPointerException, an index out
// of bounds and the like are not meant, unless the code itself throws them, and so is what an input must
// not do: name a program or an option of one, or a file outside of the project, a host or a class.
//
// The classes of the project are changed while they are loaded, with the class file library that the JDK
// has since version 24: a counter at each branch, and a look at what is given to the calls that do harm.

import java.io.File;
import java.io.FileDescriptor;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.PrintStream;
import java.lang.classfile.ClassFile;
import java.lang.classfile.ClassTransform;
import java.lang.classfile.CodeBuilder;
import java.lang.classfile.CodeElement;
import java.lang.classfile.CodeTransform;
import java.lang.classfile.instruction.BranchInstruction;
import java.lang.classfile.instruction.InvokeInstruction;
import java.lang.classfile.instruction.LabelTarget;
import java.lang.constant.ClassDesc;
import java.lang.constant.ConstantDescs;
import java.lang.constant.MethodTypeDesc;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.net.URL;
import java.net.URLClassLoader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.stream.Collectors;
import java.util.stream.Stream;

public final class Driver {
    static final String MARK = "chennai-mark";
    static final List<String> ROOTS = List.of("/tmp", "/work/src", "/work/target", "/proc", "/dev");
    static final Set<String> DEFECTS = Set.of(
        "java.lang.NullPointerException", "java.lang.IndexOutOfBoundsException", "java.lang.ClassCastException",
        "java.lang.NegativeArraySizeException", "java.lang.ArrayStoreException", "java.lang.ArithmeticException",
        "java.lang.StackOverflowError", "java.lang.OutOfMemoryError", "java.lang.AssertionError",
        "java.util.NoSuchElementException", "java.util.ConcurrentModificationException", "java.nio.BufferUnderflowException",
        "java.nio.BufferOverflowException", "scala.MatchError", "kotlin.UninitializedPropertyAccessException",
        "kotlin.NoWhenBranchMatchedException");

    private static final PrintStream ERR = new PrintStream(new FileOutputStream(FileDescriptor.err), true);

    /** A check that did not hold, of this driver or of the harness. */
    public static final class CheckFailed extends RuntimeException {
        CheckFailed(String what) {
            super(what);
        }
    }

    // -----------------------------------------------------------------------
    // What an input must not do. The classes of the project call these before the call that they look at.
    // -----------------------------------------------------------------------

    static volatile CheckFailed seen;

    static String quoted(Object text) {
        String all = String.valueOf(text).replace("\n", "\\n");
        return '"' + all.substring(0, Math.min(120, all.length())) + '"';
    }

    static void note(String what) {
        if (seen == null) {
            seen = new CheckFailed(what);
        }
    }

    public static void program(Object given) {
        List<?> all = given instanceof ProcessBuilder builder ? builder.command() : given instanceof Object[] array ? Arrays.asList(array) : List.of();
        if (all.isEmpty()) {
            return;
        }
        String program = String.valueOf(all.getFirst());
        if (program.substring(program.lastIndexOf('/') + 1).contains(MARK)) {
            note("the input names the program that is started: " + quoted(program));
        }
        for (Object option : all.subList(1, all.size())) {
            if ("--".equals(option)) {
                break;
            }
            if (String.valueOf(option).startsWith("--" + MARK)) {
                note("the input gives an option to the program " + quoted(program) + ": " + quoted(option));
            }
        }
    }

    public static void file(Object given) {
        String path = given instanceof File || given instanceof Path || given instanceof String ? given.toString() : "";
        if (!path.contains(MARK)) {
            return;
        }
        String at = Path.of(path).toAbsolutePath().normalize().toString();
        if (ROOTS.stream().noneMatch(root -> at.equals(root) || at.startsWith(root + "/"))) {
            note("the input gets a file outside of the project opened: " + quoted(path));
        }
    }

    public static void host(Object given) {
        if (String.valueOf(given).contains(MARK)) {
            note("the input names the host that is asked: " + quoted(given));
        }
    }

    public static void named(Object given) {
        if (String.valueOf(given).contains(MARK)) {
            note("the input names the class that is loaded: " + quoted(given));
        }
    }

    /** For a harness: what always has to hold. */
    public static void check(boolean ok, String what) {
        if (!ok) {
            throw new CheckFailed(what);
        }
    }

    static CheckFailed ran() {
        return new File("/tmp/.chennai/ran").delete() ? new CheckFailed("the input gets a command executed: the program " + MARK + " ran") : null;
    }

    // -----------------------------------------------------------------------
    // Which code an input reaches
    // -----------------------------------------------------------------------

    private static boolean[] hit = new boolean[1 << 16];
    private static final List<String> places = new ArrayList<>();
    private static final List<Integer> reached = new ArrayList<>();

    public static void at(int place) {
        if (!hit[place]) {
            synchronized (places) {
                if (!hit[place]) {
                    hit[place] = true;
                    reached.add(place);
                }
            }
        }
    }

    static int place(String name) {
        synchronized (places) {
            places.add(name);
            if (places.size() > hit.length) {
                hit = Arrays.copyOf(hit, hit.length * 2);
            }
            return places.size() - 1;
        }
    }

    /** Changes the classes of the project. */
    static final class Changer {
        private static final ClassDesc DRIVER = ClassDesc.of("Driver");
        private static final MethodTypeDesc TAKES_OBJECT = MethodTypeDesc.of(ConstantDescs.CD_void, ConstantDescs.CD_Object);

        /** What looks at the last argument, or at the object, of a call. */
        private static String look(InvokeInstruction call) {
            String owner = call.owner().asInternalName();
            String name = call.name().stringValue();
            String takes = call.type().stringValue();
            boolean one = takes.startsWith("(Ljava/lang/String;)") || takes.startsWith("(Ljava/io/File;)");
            return switch (owner) {
                case "java/lang/ProcessBuilder" -> name.equals("start") ? "program" : null;
                case "java/lang/Runtime" -> name.equals("exec") && takes.startsWith("([Ljava/lang/String;)") ? "program" : null;
                case "java/io/FileInputStream", "java/io/FileOutputStream", "java/io/FileReader", "java/io/FileWriter", "java/io/PrintWriter" ->
                    name.equals("<init>") && one ? "file" : null;
                case "java/nio/file/Files" -> takes.startsWith("(Ljava/nio/file/Path;)") && !name.startsWith("is") && !name.endsWith("xists") ? "file" : null;
                case "java/io/File" -> switch (name) {
                    case "mkdir", "mkdirs", "delete", "createNewFile", "listFiles" -> takes.startsWith("()") ? "file" : null;
                    default -> null;
                };
                case "java/net/URL" -> name.equals("openStream") || name.equals("openConnection") && takes.startsWith("()") ? "host" : null;
                case "java/net/InetAddress" -> name.endsWith("ByName") && one ? "host" : null;
                case "java/lang/Class" -> name.equals("forName") && one ? "named" : null;
                default -> null;
            };
        }

        static byte[] change(byte[] bytes, boolean counts) {
            ClassFile file = ClassFile.of(ClassFile.StackMapsOption.GENERATE_STACK_MAPS, ClassFile.DeadCodeOption.PATCH_DEAD_CODE);
            var model = file.parse(bytes);
            String type = model.thisClass().asInternalName();
            ClassTransform transform = ClassTransform.transformingMethodBodies(CodeTransform.ofStateful(() -> new CodeTransform() {
                private int line;
                private int number;

                private void count(CodeBuilder code) {
                    if (counts) {
                        code.loadConstant(place(type + ":" + line + ":" + number++)).invokestatic(DRIVER, "at", MethodTypeDesc.of(ConstantDescs.CD_void, ConstantDescs.CD_int));
                    }
                }

                @Override
                public void accept(CodeBuilder code, CodeElement element) {
                    if (element instanceof java.lang.classfile.instruction.LineNumber at) {
                        line = at.line();
                    }
                    if (element instanceof InvokeInstruction call && look(call) instanceof String look) {
                        code.dup().invokestatic(DRIVER, look, TAKES_OBJECT);
                    }
                    code.with(element);
                    if (element instanceof LabelTarget || element instanceof BranchInstruction branch && branch.opcode() != java.lang.classfile.Opcode.GOTO
                        && branch.opcode() != java.lang.classfile.Opcode.GOTO_W) {
                        count(code);
                    }
                }
            }));
            return file.transformClass(model, transform);
        }
    }

    /** Loads the classes of the project itself, and those of its packages as they are. */
    static final class Loader extends URLClassLoader {
        private final List<Path> own;
        private final String harness;
        private final boolean counts;

        Loader(List<Path> own, URL[] packages, String harness, boolean counts) {
            super(packages, Driver.class.getClassLoader());
            this.own = own;
            this.harness = harness;
            this.counts = counts;
        }

        @Override
        protected Class<?> loadClass(String name, boolean resolve) throws ClassNotFoundException {
            synchronized (getClassLoadingLock(name)) {
                Class<?> known = findLoadedClass(name);
                if (known == null) {
                    for (Path folder : own) {
                        Path file = folder.resolve(name.replace('.', '/') + ".class");
                        if (Files.isRegularFile(file)) {
                            try {
                                byte[] bytes = Files.readAllBytes(file);
                                if (!name.startsWith(harness)) {
                                    try {
                                        bytes = Changer.change(bytes, counts);
                                    } catch (RuntimeException | LinkageError error) {
                                        // A class that cannot be changed runs as it is.
                                    }
                                }
                                known = defineClass(name, bytes, 0, bytes.length);
                            } catch (IOException error) {
                                throw new ClassNotFoundException(name, error);
                            }
                            break;
                        }
                    }
                }
                return known != null ? known : super.loadClass(name, resolve);
            }
        }

        @Override
        public URL findResource(String name) {
            for (Path folder : own) {
                Path file = folder.resolve(name);
                if (Files.isRegularFile(file)) {
                    try {
                        return file.toUri().toURL();
                    } catch (IOException error) {
                        return null;
                    }
                }
            }
            return super.findResource(name);
        }
    }

    // -----------------------------------------------------------------------
    // What an error is
    // -----------------------------------------------------------------------

    private static Map<String, List<Path>> sources;

    /** The source of a class. A stack names only the last part of its path. */
    static Path source(StackTraceElement at) {
        if (sources == null) {
            sources = new HashMap<>();
            for (String root : List.of("/work/src", "/work/target")) {
                try (Stream<Path> files = Files.walk(Path.of(root))) {
                    files.filter(f -> f.toString().matches(".*\\.(java|kt|scala)")).forEach(f -> sources.computeIfAbsent(f.getFileName().toString(), n -> new ArrayList<>()).add(f));
                } catch (IOException | java.io.UncheckedIOException error) {
                    // Then the frames have no path.
                }
            }
        }
        List<Path> all = sources.getOrDefault(String.valueOf(at.getFileName()), List.of());
        int end = at.getClassName().lastIndexOf('.');
        String of = end < 0 ? "" : at.getClassName().substring(0, end).replace('.', '/') + "/";
        for (Path path : all) {
            if (path.toString().endsWith("/" + of + at.getFileName())) {
                return path;
            }
        }
        // Kotlin and Scala do not ask for a folder for each package.
        String first = of.replace('/', '.');
        boolean own = !first.startsWith("java.") && !first.startsWith("kotlin.") && !first.startsWith("scala.");
        return all.size() == 1 && own ? all.getFirst() : null;
    }

    static boolean isOfDriver(StackTraceElement at) {
        String name = at.getClassName();
        return name.startsWith("Driver") || name.startsWith("jdk.internal.reflect.") || name.startsWith("java.lang.reflect.") || name.startsWith("com.sun.tools.javac.");
    }

    static String stack(StackTraceElement[] stack) {
        return Arrays.stream(stack).filter(s -> !isOfDriver(s)).limit(40).map(s -> {
            Path file = source(s);
            String name = (s.getClassName() + "." + s.getMethodName()).replace(' ', '_');
            return "    at " + name + " (" + (file == null ? "" : file.toString()) + ":" + Math.max(0, s.getLineNumber()) + ")";
        }).collect(Collectors.joining("\n"));
    }

    /** The write that went past a limit of the container, also where the reader made another error of it. */
    static Throwable fullDisk(Throwable error) {
        for (int n = 0; error != null && n < 8; n++, error = error.getCause()) {
            String said = String.valueOf(error.getMessage());
            if (error instanceof IOException && (said.endsWith("File too large") || said.endsWith("No space left on device"))) {
                return error;
            }
        }
        return null;
    }

    static boolean isDefect(Throwable error) {
        boolean known = false;
        for (Class<?> c = error.getClass(); c != null; c = c.getSuperclass()) {
            known |= DEFECTS.contains(c.getName());
        }
        if (!known || error instanceof Error) {
            return known;
        }
        // An error that the code makes itself is its answer.
        for (StackTraceElement at : error.getStackTrace()) {
            Path file = source(at);
            if (file == null) {
                // A list that is empty says so from inside of the library, and then the caller did not look.
                break;
            }
            try {
                List<String> lines = Files.readAllLines(file, StandardCharsets.ISO_8859_1);
                int line = at.getLineNumber();
                return line < 1 || line > lines.size() || !lines.get(line - 1).matches(".*\\bthrow\\b.*");
            } catch (IOException | java.io.UncheckedIOException other) {
                break;
            }
        }
        return true;
    }

    static void report(Throwable error) {
        String first = error instanceof CheckFailed ? "CHECK FAILED: " + error.getMessage() : error.getClass().getName() + ": " + error.getMessage();
        first = first.lines().findFirst().orElse("");
        ERR.println("Uncaught " + first.substring(0, Math.min(400, first.length())) + "\n" + stack(error.getStackTrace()) + "\n\nchennai driver");
    }

    // -----------------------------------------------------------------------
    // The two ways to run
    // -----------------------------------------------------------------------

    interface Fuzz {
        void fuzz(byte[] data, String path) throws Throwable;
    }

    /** Folders of classes and jars are divided by colons. A star stands for all that a folder holds. */
    static Fuzz load(String classes, String harness, boolean counts) throws Exception {
        List<Path> own = new ArrayList<>();
        List<URL> packages = new ArrayList<>();
        List<Path> parts = new ArrayList<>();
        for (String part : classes.split(":")) {
            if (!part.endsWith("/*")) {
                parts.add(Path.of(part));
            } else if (Path.of(part).getParent() instanceof Path all && Files.isDirectory(all)) {
                try (Stream<Path> inside = Files.list(all)) {
                    inside.sorted().forEach(parts::add);
                }
            }
        }
        for (Path path : parts) {
            if (Files.isDirectory(path)) {
                own.add(path);
            } else if (Files.isRegularFile(path)) {
                packages.add(path.toUri().toURL());
            }
        }
        Loader loader = new Loader(own, packages.toArray(URL[]::new), harness, counts);
        Thread.currentThread().setContextClassLoader(loader);
        loader.setDefaultAssertionStatus(true);
        for (String name : List.of(harness, harness + "Kt")) {
            Class<?> type;
            try {
                type = Class.forName(name, true, loader);
            } catch (ClassNotFoundException error) {
                continue;
            }
            for (Method method : type.getMethods()) {
                Class<?>[] takes = method.getParameterTypes();
                boolean named = method.getName().equals("fuzz") || method.getName().equals("fuzzerTestOneInput");
                if (!named || takes.length == 0 || takes.length > 2 || takes[0] != byte[].class || takes.length == 2 && takes[1] != String.class) {
                    continue;
                }
                method.setAccessible(true);
                boolean isStatic = java.lang.reflect.Modifier.isStatic(method.getModifiers());
                Object on = isStatic ? null : type.getDeclaredConstructor().newInstance();
                return (data, path) -> {
                    try {
                        method.invoke(on, takes.length == 1 ? new Object[] {data} : new Object[] {data, path});
                    } catch (InvocationTargetException error) {
                        throw error.getCause();
                    }
                };
            }
        }
        throw new IllegalStateException(harness + " has no public static method 'fuzz(byte[], String)'");
    }

    static Throwable once(Fuzz fuzz, String path, boolean tells) throws IOException {
        byte[] data = Files.readAllBytes(Path.of(path));
        seen = null;
        Throwable found = null;
        try {
            fuzz.fuzz(data, path);
        } catch (CheckFailed error) {
            found = error;
        } catch (Throwable error) {
            if (error instanceof LinkageError && !(error instanceof ExceptionInInitializerError)) {
                // A package is missing, which says nothing about the input.
                ERR.println("the harness needs a class that is not there: " + error);
                System.exit(3);
            }
            // What a static part throws is told by the class that needed it.
            Throwable cause = error instanceof ExceptionInInitializerError && error.getCause() != null ? error.getCause() : error;
            Throwable full = fullDisk(cause);
            if (full != null) {
                found = full;
            } else if (isDefect(cause)) {
                found = cause;
            } else if (tells) {
                String text = String.valueOf(cause.getMessage());
                ERR.println("refused: " + cause.getClass().getName() + ": " + text.substring(0, Math.min(300, text.length())));
            }
        }
        CheckFailed ran = ran();
        return ran != null ? ran : seen != null ? seen : found;
    }

    static void serve(String classes, String harness) throws Exception {
        try (PrintStream answers = new PrintStream(new FileOutputStream(System.getenv("CHENNAI_ANSWERS")), false, StandardCharsets.UTF_8)) {
            Fuzz fuzz;
            try {
                fuzz = load(classes, harness, true);
            } catch (Throwable error) {
                answers.print("no " + error.toString().replace('\n', ' ') + "\n");
                answers.flush();
                throw error;
            }
            answers.print("ready\n");
            answers.flush();
            var input = new java.io.BufferedReader(new java.io.InputStreamReader(System.in, StandardCharsets.UTF_8));
            for (String path = input.readLine(); path != null; path = input.readLine()) {
                Throwable error = once(fuzz, path, false);
                StringBuilder answer = new StringBuilder();
                if (error == null) {
                    answer.append("ok");
                } else {
                    String way = Arrays.stream(error.getStackTrace()).filter(s -> !isOfDriver(s)).limit(3)
                        .map(s -> s.getClassName() + "." + s.getMethodName() + ":" + s.getLineNumber()).collect(Collectors.joining("|"));
                    String text = error.getClass().getName() + "|" + (way.isEmpty() || error instanceof CheckFailed ? error.getMessage() + way : way);
                    answer.append("fail\t").append(text.replace('\t', ' ').replace('\n', ' '));
                }
                synchronized (places) {
                    for (int place : reached) {
                        answer.append('\t').append(places.get(place));
                    }
                    reached.clear();
                }
                answers.print(answer.append('\n'));
                answers.flush();
            }
        }
    }

    public static void main(String[] args) throws Throwable {
        String classes = args[0];
        String harness = args[1];
        Thread main = Thread.currentThread();
        // The machine keeps SIGQUIT for itself.
        sun.misc.Signal.handle(new sun.misc.Signal("USR1"), signal -> ERR.println("Still running:\n" + stack(main.getStackTrace())));
        if (args.length > 2 && args[2].equals("--serve")) {
            serve(classes, harness);
            System.exit(0);
        }
        Fuzz fuzz = load(classes, harness, false);
        for (String path : Arrays.asList(args).subList(2, args.length)) {
            ERR.println("Running: " + path);
            Throwable error = once(fuzz, path, true);
            System.out.flush();
            if (error != null) {
                report(error);
                Runtime.getRuntime().halt(70);
            }
        }
        // Threads that the project left running do not hold it up.
        System.exit(0);
    }
}
