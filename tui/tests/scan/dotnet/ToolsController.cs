using System.Data.Common;
using System.Diagnostics;
using System.Xml;
using Microsoft.AspNetCore.Mvc;

namespace Samples;

[ApiController]
[Route("tools")]
public class ToolsController : ControllerBase
{
    private readonly DbConnection connection;

    public ToolsController(DbConnection connection)
    {
        this.connection = connection;
    }

    [HttpGet("ping")]
    public IActionResult Ping([FromQuery] string host)
    {
        Process.Start("cmd.exe", "/c ping -n 1 " + host); // scan: command-injection
        return Ok();
    }

    [HttpGet("user")]
    public IActionResult UserByName([FromQuery] string name)
    {
        using var command = connection.CreateCommand();
        command.CommandText = "SELECT * FROM users WHERE name = '" + name + "'"; // scan: sql-injection
        return Ok(command.ExecuteScalar());
    }

    [HttpGet("user-bound")]
    public IActionResult UserBound([FromQuery] string name)
    {
        using var command = connection.CreateCommand();
        command.CommandText = "SELECT * FROM users WHERE name = @name";
        var parameter = command.CreateParameter();
        parameter.ParameterName = "@name";
        parameter.Value = name;
        command.Parameters.Add(parameter);
        return Ok(command.ExecuteScalar());
    }

    [HttpGet("file")]
    public IActionResult ReadFile([FromQuery] string name)
    {
        var text = System.IO.File.ReadAllText(Path.Combine("/srv/files", name)); // scan: path-traversal
        return Ok(text);
    }

    [HttpGet("file-base")]
    public IActionResult ReadFileBase([FromQuery] string name)
    {
        var text = System.IO.File.ReadAllText(Path.Combine("/srv/files", Path.GetFileName(name)));
        return Ok(text);
    }

    [HttpGet("node")]
    public IActionResult Node([FromQuery] string name)
    {
        var document = new XmlDocument();
        var nodes = document.SelectNodes("//user[@name='" + name + "']"); // scan: xpath-injection
        return Ok(nodes?.Count);
    }

    [HttpGet("go")]
    public IActionResult Go([FromQuery] string next)
    {
        return Redirect(next); // scan: open-redirect
    }

    [HttpGet("go-local")]
    public IActionResult GoLocal([FromQuery] string next)
    {
        return LocalRedirect(next);
    }
}
