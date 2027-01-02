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
        If size > lines.Length - 1 Then
            Throw New FormatException("the list of folders ends early")
        End If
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
                    If Not Regex.IsMatch(file(0), "^[0-9]{1,9}$") OrElse Integer.Parse(file(0)) >= size OrElse file.Length < 2 Then
                        Throw New FormatException("there is no folder " & file(0))
                    End If
                    files.Add(folders(Integer.Parse(file(0))) & "/" & file(1))
                Case "next"
                    ' Only forward, so that it ends.
                    If Not Regex.IsMatch(rest, "^[0-9]{1,9}$") OrElse Integer.Parse(rest) < at Then
                        Throw New FormatException(rest & " is no line after this one")
                    End If
                    at = Integer.Parse(rest)
                Case "owner"
                    If Not Regex.IsMatch(rest, "^[a-z]+$") Then
                        Throw New FormatException(rest & " is no name")
                    End If
                Case ""
                Case Else
                    Throw New FormatException("the kind " & part(0) & " is unknown")
            End Select
        End While
        Return files
    End Function
End Module
