package shop;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.*;

@RestController
public class FileController {
  private static final Path BASE = Paths.get("/srv/files");

  @GetMapping("/file")
  @PreAuthorize("isAuthenticated()")
  public byte[] file(@RequestParam String name) throws IOException {
    Path path = BASE.resolve(name).normalize();
    if (!path.startsWith(BASE)) {
      throw new IllegalArgumentException(name);
    }
    return Files.readAllBytes(path);
  }
}
