// Gives an input to PackageList.Parse, and prints the files that it finds.
using System.Text;
using Pkgdb;

public static class Harness
{
    public static void Fuzz(byte[] data, string path)
    {
        foreach (var file in PackageList.Parse(Encoding.UTF8.GetString(data)))
        {
            Console.WriteLine("record " + file);
        }
        Console.WriteLine("ok");
    }
}
