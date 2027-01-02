// Writes valid files and files with one suspected defect each.
string[] valid = ["folders 2", "/bin", "/etc", "file 0 ls", "next 5", "file 1 hosts.conf"];
string[] records = ["/bin/ls", "/etc/hosts.conf"];
var (seeds, cases) = (args[0], args[1]);

void Write(string folder, string name, string[] lines, string[]? read = null)
{
    File.WriteAllLines(Path.Combine(folder, name), lines);
    if (read != null)
    {
        File.WriteAllLines(Path.Combine(folder, name + ".records"), read);
    }
}

string[] Changed(int at, string line) => [.. valid.Select((old, n) => n == at ? line : old)];

Write(seeds, "two-folders.txt", valid, records);
Write(seeds, "empty.txt", ["folders 0"]);
Write(cases, "control.txt", valid, records);
Write(cases, "folder-missing.txt", Changed(3, "file 7 ls"));
Write(cases, "next-loop.txt", Changed(4, "next 4"));
Write(cases, "folders-many.txt", ["folders 999999999"]);
Write(cases, "kind-unknown.txt", Changed(4, "link 0 ls"), records);
Write(cases, "owner-command.txt", Changed(4, "owner $(chennai-mark)"));
