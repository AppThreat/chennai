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
        if (size > lines.Length - 1)
        {
            throw new FormatException("the list of folders ends early");
        }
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
                    if (!Regex.IsMatch(file[0], "^[0-9]{1,9}$") || int.Parse(file[0]) >= size || file.Length < 2)
                    {
                        throw new FormatException("there is no folder " + file[0]);
                    }
                    files.Add(folders[int.Parse(file[0])] + "/" + file[1]);
                    break;
                case "next":
                    // Only forward, so that it ends.
                    if (!Regex.IsMatch(rest, "^[0-9]{1,9}$") || int.Parse(rest) < at)
                    {
                        throw new FormatException(rest + " is no line after this one");
                    }
                    at = int.Parse(rest);
                    break;
                case "owner":
                    if (!Regex.IsMatch(rest, "^[a-z]+$"))
                    {
                        throw new FormatException(rest + " is no name");
                    }
                    break;
                case "":
                    break;
                default:
                    throw new FormatException("the kind " + part[0] + " is unknown");
            }
        }
        return files;
    }
}
