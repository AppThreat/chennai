package demo;

@Controller
public class PageController {

    @GetMapping("/page")
    public String page(@RequestParam("name") String name, @RequestParam int count, Model model) {
        model.addAttribute("name", name);
        model.addAttribute("clean", HtmlUtils.htmlEscape(name));
        model.addAttribute("count", count);
        model.addAttribute("intro", "<b>Welcome</b>");
        return "page";
    }
}
