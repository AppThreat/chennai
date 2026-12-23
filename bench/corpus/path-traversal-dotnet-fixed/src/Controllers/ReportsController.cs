using System.IO;
using Microsoft.AspNetCore.Mvc;

namespace Reports.Controllers;

[ApiController]
[Route("reports")]
public class ReportsController : ControllerBase
{
    private const string Root = "/srv/reports";

    [HttpGet("download")]
    public IActionResult Download([FromQuery] string name)
    {
        var path = Path.GetFullPath(Path.Combine(Root, name));
        if (!path.StartsWith(Root + Path.DirectorySeparatorChar))
        {
            return NotFound();
        }
        var content = System.IO.File.ReadAllBytes(path);
        return File(content, "application/pdf");
    }
}
