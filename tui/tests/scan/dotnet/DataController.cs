using System.Net.Http;
using System.Security.Cryptography;
using System.Text;
using System.Xml;
using System.Xml.Serialization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using Newtonsoft.Json;

namespace Samples;

public class Item
{
    public int Id { get; set; }
}

public class Reset
{
    public string email { get; set; } = "";
    public string key { get; set; } = "";
}

[Route("data")]
public class DataController : Controller
{
    private readonly DbContext context;

    public DataController(DbContext context)
    {
        this.context = context;
    }

    [HttpGet("search")]
    public IActionResult Search(string word)
    {
        var query = $"SELECT * FROM items WHERE name LIKE '%{word}%'";
        return Ok(context.Set<Item>().FromSql(query).ToList()); // scan: sql-injection
    }

    [HttpGet("search-bound")]
    public IActionResult SearchBound(string word)
    {
        return Ok(context.Set<Item>().FromSql($"SELECT * FROM items WHERE name = {word}").ToList());
    }

    [HttpGet("count")]
    public IActionResult Count(string word)
    {
        context.Database.ExecuteSqlRaw("DELETE FROM items WHERE name = '" + word + "'"); // scan: sql-injection
        context.Database.ExecuteSqlRaw("DELETE FROM items WHERE name = {0}", word);
        return Ok();
    }

    [HttpGet("fetch")]
    public async Task<IActionResult> Fetch()
    {
        var client = new HttpClient();
        var address = HttpContext.Request.Query["url"].ToString();
        var reply = await client.GetAsync(address); // scan: ssrf
        return Ok(reply.StatusCode);
    }

    [HttpGet("fetch-fixed")]
    public async Task<IActionResult> FetchFixed()
    {
        var client = new HttpClient();
        var name = HttpContext.Request.Query["name"].ToString();
        var reply = await client.GetAsync("https://example.org/items/" + name);
        return Ok(reply.StatusCode);
    }

    [HttpPost("import")]
    public IActionResult Import()
    {
        var document = new XmlDocument();
        document.Load(HttpContext.Request.Body);
        var type = document.DocumentElement!.GetAttribute("Type");
        var serializer = new XmlSerializer(Type.GetType(type)!); // scan: serializer-type-from-text
        return Ok(serializer.Deserialize(new XmlNodeReader(document.DocumentElement)));
    }

    [HttpPost("import-fixed")]
    public IActionResult ImportFixed()
    {
        var reader = XmlReader.Create(HttpContext.Request.Body);
        var serializer = new XmlSerializer(typeof(Item[]));
        return Ok(serializer.Deserialize(reader));
    }

    [HttpPost("reset")]
    public IActionResult Start([FromBody] Reset reset)
    {
        using var sha = SHA256.Create();
        var hash = sha.ComputeHash(Encoding.ASCII.GetBytes(reset.email)); // scan: predictable-token
        reset.key = Convert.ToHexString(hash);
        return Ok();
    }

    [HttpPost("reset-random")]
    public IActionResult StartRandom([FromBody] Reset reset)
    {
        reset.key = Convert.ToHexString(RandomNumberGenerator.GetBytes(32));
        return Ok();
    }

    public void Settings()
    {
        var weak = new HttpClientHandler();
        weak.ServerCertificateCustomValidationCallback = (message, certificate, chain, errors) => true; // scan: DOSAI-CRYPTO-TLS-CERT-VALIDATION-DISABLED
        var strong = new HttpClientHandler();
        strong.CheckCertificateRevocationList = true;
        var typed = new JsonSerializerSettings { TypeNameHandling = TypeNameHandling.All }; // scan: unsafe-type-handling
        var plain = new JsonSerializerSettings { TypeNameHandling = TypeNameHandling.None };
        var parsed = new XmlReaderSettings { DtdProcessing = DtdProcessing.Parse }; // scan: xml-dtd-allowed
        var closed = new XmlReaderSettings { DtdProcessing = DtdProcessing.Prohibit };
    }
}
