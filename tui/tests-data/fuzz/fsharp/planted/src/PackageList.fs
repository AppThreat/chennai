namespace Pkgdb

open System
open System.Diagnostics
open System.Text.RegularExpressions

/// Reads the list of files of a package.
module PackageList =
    /// Returns the files that are listed in `text`.
    let Parse (text: string) : ResizeArray<string> =
        let lines = text.Split('\n')
        if not (Regex.IsMatch(lines[0], "^folders [0-9]{1,9}$")) then
            raise (FormatException "not a package list")
        let size = int lines[0].[8..]
        let folders: string[] = Array.zeroCreate size
        Array.Copy(lines, 1, folders, 0, min size (lines.Length - 1))
        let files = ResizeArray<string>()
        let mutable at = size + 1
        while at < lines.Length do
            let part = lines[at].Split(' ', 2)
            let rest = if part.Length > 1 then part[1] else ""
            at <- at + 1
            match part[0] with
            | "file" ->
                let file = rest.Split(' ', 2)
                files.Add(folders[int file[0]] + "/" + file[1])
            | "next" ->
                at <- int rest
            | "owner" ->
                Process.Start("sh", [ "-c"; "id -u " + rest + " 2> /dev/null" ]).WaitForExit()
            | "" -> ()
            | _ -> at <- lines.Length
        files
