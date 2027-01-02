// Gives inputs to the method `Fuzz` of a harness in C#, for code in C#, F# and Visual Basic, with nothing
// but what comes with .NET.
//
//   dotnet harness.dll FILE...     each file once
//   dotnet harness.dll --serve     the path of a file on each line of standard input, and a name for each
//                                  method that it was the first to reach into the pipe CHENNAI_ANSWERS
//
// An exception that a reader throws is its answer to a damaged file. A NullReferenceException, an index out
// of range and the like are not meant, unless the code itself throws them, and so is what an input must not
// do: name a program or an option of one, or a file outside of the project.

#nullable disable
#pragma warning disable
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Runtime;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;

public static class Driver
{
    const string Mark = "chennai-mark";

    static readonly HashSet<string> Defects = new()
    {
        "System.NullReferenceException", "System.IndexOutOfRangeException", "System.ArgumentOutOfRangeException", "System.InvalidCastException",
        "System.ArrayTypeMismatchException", "System.DivideByZeroException", "System.OutOfMemoryException", "System.InsufficientExecutionStackException",
        "System.Collections.Generic.KeyNotFoundException", "System.AccessViolationException", "System.Diagnostics.UnreachableException",
        "System.Runtime.CompilerServices.SwitchExpressionException", "Microsoft.FSharp.Core.MatchFailureException",
    };

    /// <summary>A check that did not hold, of this driver or of the harness.</summary>
    public sealed class CheckFailed(string what) : Exception(what);

    /// <summary>For a harness: what always has to hold.</summary>
    public static void Check(bool ok, string what)
    {
        if (!ok)
        {
            throw new CheckFailed(what);
        }
    }

    /// <summary>For a harness: waits for a task and goes through a list, which do nothing before.</summary>
    public static void Done(object result)
    {
        if (result is System.Threading.Tasks.Task task)
        {
            task.GetAwaiter().GetResult();
            result = task.GetType().GetProperty("Result")?.GetValue(task);
        }
        if (result is System.Collections.IEnumerable all and not string)
        {
            var most = 1_000_000;
            foreach (var _ in all)
            {
                if (--most == 0)
                {
                    break;
                }
            }
        }
    }

    static CheckFailed Ran()
    {
        try
        {
            if (File.Exists("/tmp/.chennai/ran"))
            {
                File.Delete("/tmp/.chennai/ran");
                return new CheckFailed("the input gets a command executed: the program " + Mark + " ran");
            }
            if (File.Exists("/tmp/" + Mark))
            {
                File.Delete("/tmp/" + Mark);
                return new CheckFailed("the input gets a file outside of the project written: /tmp/" + Mark);
            }
        }
        catch (IOException) { }
        return null;
    }

    // -----------------------------------------------------------------------
    // What an error is
    // -----------------------------------------------------------------------

    static IEnumerable<StackFrame> Frames(Exception error) =>
        new StackTrace(error, true).GetFrames().Where(f => !IsOfDriver(f));

    static bool IsOfDriver(StackFrame frame)
    {
        var type = frame.GetMethod()?.DeclaringType;
        return type == typeof(Driver) || type?.DeclaringType == typeof(Driver) || type?.FullName?.StartsWith("System.Reflection.") == true
            || type?.FullName?.StartsWith("System.RuntimeMethodHandle") == true;
    }

    static string Name(StackFrame frame)
    {
        var method = frame.GetMethod();
        var type = method?.DeclaringType?.FullName?.Replace('+', '.') ?? "";
        return (type + "." + method?.Name).Replace(' ', '_');
    }

    static string Stack(IEnumerable<StackFrame> frames) =>
        string.Join("\n", frames.Take(40).Select(f => $"    at {Name(f)} ({f.GetFileName()}:{f.GetFileLineNumber()})"));

    /// The write that went past a limit of the container, also where the reader made another error of it.
    static Exception? FullDisk(Exception? error)
    {
        // The number of the error of the system: EFBIG or ENOSPC.
        while (error != null && !(error is IOException && error.HResult is 27 or 28))
        {
            error = error.InnerException;
        }
        return error;
    }

    static bool IsDefect(Exception error)
    {
        var known = false;
        for (var type = error.GetType(); type != null; type = type.BaseType)
        {
            known |= Defects.Contains(type.FullName ?? "");
        }
        // The library says with a plain InvalidOperationException that a list or a value is empty.
        known |= error is InvalidOperationException && Frames(error).Take(4).Any(f => Name(f) is var n && n.Contains("ThrowHelper.") && (n.Contains("NoElements") || n.Contains("NoMatch") || n.Contains("NoValue")));
        if (!known || error is OutOfMemoryException or InsufficientExecutionStackException)
        {
            return known;
        }
        // An error that the code makes itself is its answer, also by a helper such as ThrowIfNegative.
        var first = Frames(error).FirstOrDefault();
        if (first?.GetFileName() is string file && first.GetFileLineNumber() > 0 && File.Exists(file))
        {
            var line = File.ReadLines(file).Skip(first.GetFileLineNumber() - 1).FirstOrDefault() ?? "";
            return !System.Text.RegularExpressions.Regex.IsMatch(line, @"\b([Tt]hrow|raise|invalidArg|failwith)\b");
        }
        return !Frames(error).TakeWhile(f => f.GetFileName() == null).Any(f => Name(f).Contains(".ThrowIf"));
    }

    static void Report(Exception error)
    {
        var said = error is CheckFailed ? "CHECK FAILED: " + error.Message : error.GetType().FullName + ": " + (FullDisk(error) == error ? $"[Errno {error.HResult}] " : "") + error.Message;
        said = said.Split('\n')[0].TrimEnd('\r');
        Console.Error.WriteLine($"Uncaught {said[..Math.Min(400, said.Length)]}\n{Stack(Frames(error))}\n\nchennai driver");
    }

    // -----------------------------------------------------------------------
    // The two ways to run
    // -----------------------------------------------------------------------

    static Action<byte[], string> Load()
    {
        foreach (var type in Assembly.GetExecutingAssembly().GetTypes().Where(t => t != typeof(Driver)))
        {
            foreach (var method in type.GetMethods(BindingFlags.Public | BindingFlags.Static).Where(m => m.Name == "Fuzz"))
            {
                var takes = method.GetParameters().Select(p => p.ParameterType).ToArray();
                if (takes.Length == 2 && takes[0] == typeof(byte[]) && takes[1] == typeof(string) && method.ReturnType == typeof(void))
                {
                    return method.CreateDelegate<Action<byte[], string>>();
                }
            }
        }
        throw new InvalidOperationException("the harness has no 'public static void Fuzz(byte[] data, string path)'");
    }

    // Where an input was that was ended.
    static StackTrace ended;

    static Exception Once(Action<byte[], string> fuzz, string path, bool tells)
    {
        var data = File.ReadAllBytes(path);
        Exception found = null;
        try
        {
            fuzz(data, path);
        }
        catch (ThreadAbortException abort)
        {
            ended = new StackTrace(abort, true);
            throw;
        }
        catch (CheckFailed error)
        {
            found = error;
        }
        catch (Exception error)
        {
            var cause = error;
            // What a static part or a task throws is told by what needed it.
            while (cause is TypeInitializationException or TargetInvocationException or AggregateException && cause.InnerException != null)
            {
                cause = cause.InnerException;
            }
            if (cause is FileNotFoundException or FileLoadException or TypeLoadException or MissingMethodException && cause.Message.Contains("assembly"))
            {
                // A package is missing, which says nothing about the input.
                Console.Error.WriteLine("the harness needs a package that is not there: " + cause.Message);
                Environment.Exit(3);
            }
            if (FullDisk(cause) is Exception full)
            {
                found = full;
            }
            else if (IsDefect(cause))
            {
                found = cause;
            }
            else if (tells)
            {
                var said = cause.Message.Replace('\n', ' ');
                Console.Error.WriteLine($"refused: {cause.GetType().FullName}: {said[..Math.Min(300, said.Length)]}");
            }
        }
        return Ran() ?? found;
    }

    static int Serve()
    {
        using var answers = new StreamWriter(Environment.GetEnvironmentVariable("CHENNAI_ANSWERS")!, false, new UTF8Encoding(false)) { NewLine = "\n", AutoFlush = true };
        Action<byte[], string> fuzz;
        try
        {
            fuzz = Load();
        }
        catch (Exception error)
        {
            answers.WriteLine("no " + error.Message.Replace('\n', ' '));
            return 1;
        }
        answers.WriteLine("ready");
        long number = 0;
        for (var path = Console.In.ReadLine(); path != null; path = Console.In.ReadLine())
        {
            // A method is compiled when it runs for the first time, and with it the parts that it is made of.
            var before = JitInfo.GetCompiledMethodCount();
            var error = Once(fuzz, path, false);
            var answer = new StringBuilder();
            if (error == null)
            {
                answer.Append("ok");
            }
            else
            {
                var way = string.Join("|", Frames(error).Take(3).Select(f => Name(f) + ":" + f.GetFileLineNumber()));
                var text = error.GetType().FullName + "|" + (way == "" || error is CheckFailed ? error.Message + way : way);
                answer.Append("fail\t").Append(text.Replace('\t', ' ').Replace('\n', ' ').Replace('\r', ' '));
            }
            for (var n = JitInfo.GetCompiledMethodCount() - before; n > 0 && error == null; n--)
            {
                answer.Append("\tmethod ").Append(number++);
            }
            answers.WriteLine(answer);
        }
        return 0;
    }

    /// <summary>Runs an input for a moment, ends it where it is, and says where that was.</summary>
    static int Where(string path)
    {
        var fuzz = Load();
        Console.SetOut(TextWriter.Null);
        using var stop = new CancellationTokenSource(600);
        try
        {
            ControlledExecution.Run(() => Once(fuzz, path, false), stop.Token);
        }
        catch (OperationCanceledException) { }
        var frames = (ended?.GetFrames() ?? []).Where(f => !IsOfDriver(f)).ToList();
        Console.Error.WriteLine(Stack(frames));
        return frames.Count > 0 ? 0 : 1;
    }

    /// <summary>The runtime does not say where a thread is, only where it ended one, and sometimes that ends the
    /// whole process. So another process does it, more than once if it has to.</summary>
    static void Say(string path)
    {
        for (var again = 0; again < 3; again++)
        {
            var start = new ProcessStartInfo(Environment.ProcessPath!, [Assembly.GetExecutingAssembly().Location, "--where", path])
            {
                RedirectStandardError = true, RedirectStandardOutput = true, RedirectStandardInput = true,
            };
            using var other = Process.Start(start)!;
            var said = other.StandardError.ReadToEnd();
            other.WaitForExit();
            if (other.ExitCode == 0)
            {
                Console.Error.WriteLine("Still running:\n" + said.TrimEnd());
                return;
            }
        }
    }

    public static int Main(string[] args)
    {
        if (args is ["--serve"])
        {
            return Serve();
        }
        if (args is ["--where", var asked])
        {
            return Where(asked);
        }
        var fuzz = Load();
        var now = "";
        using var ask = PosixSignalRegistration.Create(PosixSignal.SIGQUIT, context =>
        {
            context.Cancel = true;
            Say(now);
        });
        foreach (var path in args)
        {
            now = path;
            Console.Error.WriteLine("Running: " + path);
            var error = Once(fuzz, path, true);
            Console.Out.Flush();
            if (error != null)
            {
                Report(error);
                Environment.Exit(70);
            }
        }
        // Threads that the project left running do not hold it up.
        Environment.Exit(0);
        return 0;
    }
}
