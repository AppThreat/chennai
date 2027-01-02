// A program of its own, which takes its runtime along when it is published.
namespace Pkgdb;

internal static class Program
{
    private static int Main(string[] args) => args.Length == 1 && File.Exists(args[0]) ? 0 : 1;
}
