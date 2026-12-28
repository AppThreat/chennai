package shop;

import java.io.StringReader;
import javax.xml.parsers.DocumentBuilder;
import javax.xml.parsers.DocumentBuilderFactory;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.client.RestTemplate;
import org.xml.sax.InputSource;
import org.yaml.snakeyaml.Yaml;
import org.yaml.snakeyaml.constructor.SafeConstructor;

@RestController
public class Remote {
    @GetMapping("/mirror")
    public String mirror(@RequestParam String url) {
        return new RestTemplate().getForObject(url, String.class); // scan: ssrf
    }

    @GetMapping("/proxied")
    public String proxied(@RequestParam String url) {
        return "/proxied " + new RestTemplate().getForObject(url, String.class); // scan: ssrf
    }

    @PostMapping("/order")
    public String order(@RequestBody String body) throws Exception {
        DocumentBuilder builder = DocumentBuilderFactory.newInstance().newDocumentBuilder();
        return builder.parse(new InputSource(new StringReader(body))).getDocumentURI(); // scan: xml-external-entity
    }

    @PostMapping("/order-checked")
    public String orderChecked(@RequestBody String body) throws Exception {
        DocumentBuilderFactory factory = DocumentBuilderFactory.newInstance();
        factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
        DocumentBuilder builder = factory.newDocumentBuilder();
        return builder.parse(new InputSource(new StringReader(body))).getDocumentURI();
    }

    @PostMapping("/settings")
    public Object settings(@RequestBody String body) {
        Yaml yaml = new Yaml();
        return yaml.load(body); // scan: unsafe-deserialization
    }

    @PostMapping("/settings-checked")
    public Object settingsChecked(@RequestBody String body) {
        Yaml yaml = new Yaml(new SafeConstructor());
        return yaml.load(body);
    }

    @GetMapping("/leave")
    public String leave(@RequestParam String to) {
        return "redirect:" + to; // scan: open-redirect
    }
}
