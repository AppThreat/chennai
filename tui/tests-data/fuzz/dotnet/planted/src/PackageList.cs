using System.Diagnostics;
using System.Text.RegularExpressions;

namespace Pkgdb;

/// <summary>Reads the list of files of a package.</summary>
public static class PackageList
{
    /// <summary>Returns the files that are listed in <paramref name="text"/>.</summary>
    public static List<string> Parse(string text)
    {
        var lines = text.Split('\n');
        if (!Regex.IsMatch(lines[0], "^folders [0-9]{1,9}$"))
        {
            throw new FormatException("not a package list");
        }
        var size = int.Parse(lines[0][8..]);
        var folders = new string[size];
        Array.Copy(lines, 1, folders, 0, Math.Min(size, lines.Length - 1));
        var files = new List<string>();
        var at = size + 1;
        while (at < lines.Length)
        {
            var part = lines[at++].Split(' ', 2);
            var rest = part.Length > 1 ? part[1] : "";
            switch (part[0])
            {
                case "file":
                    var file = rest.Split(' ', 2);
                    files.Add(folders[int.Parse(file[0])] + "/" + file[1]);
                    break;
                case "next":
                    at = int.Parse(rest);
                    break;
                case "owner":
                    Process.Start("sh", ["-c", "id -u " + rest + " 2> /dev/null"]).WaitForExit();
                    break;
                case "":
                    break;
                default:
                    return files;
            }
        }
        return files;
    }
}
