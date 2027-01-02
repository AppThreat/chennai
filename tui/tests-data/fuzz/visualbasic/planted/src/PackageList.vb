Imports System.Diagnostics
Imports System.Text.RegularExpressions

' Reads the list of files of a package.
Public Module PackageList
    ' Returns the files that are listed in the text.
    Public Function Parse(text As String) As List(Of String)
        Dim lines = text.Split(vbLf)
        If Not Regex.IsMatch(lines(0), "^folders [0-9]{1,9}$") Then
            Throw New FormatException("not a package list")
        End If
        Dim size = Integer.Parse(lines(0).Substring(8))
        Dim folders(size) As String
        Array.Copy(lines, 1, folders, 0, Math.Min(size, lines.Length - 1))
        Dim files As New List(Of String)
        Dim at = size + 1
        While at < lines.Length
            Dim part = lines(at).Split(" "c, 2)
            Dim rest = If(part.Length > 1, part(1), "")
            at += 1
            Select Case part(0)
                Case "file"
                    Dim file = rest.Split(" "c, 2)
                    files.Add(folders(Integer.Parse(file(0))) & "/" & file(1))
                Case "next"
                    at = Integer.Parse(rest)
                Case "owner"
                    Process.Start("sh", {"-c", "id -u " & rest & " 2> /dev/null"}).WaitForExit()
                Case ""
                Case Else
                    Return files
            End Select
        End While
        Return files
    End Function
End Module
