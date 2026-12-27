package shop;

import java.security.Principal;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.*;

@RestController
public class OrderController {
  private final JdbcTemplate jdbc;

  public OrderController(JdbcTemplate jdbc) {
    this.jdbc = jdbc;
  }

  @GetMapping("/orders/{id}")
  @PreAuthorize("isAuthenticated()")
  public Object order(@PathVariable long id, Principal me) {
    return jdbc.queryForMap("SELECT * FROM orders WHERE id = ? AND owner = ?", id, me.getName());
  }

  @DeleteMapping("/orders/{id}")
  @PreAuthorize("isAuthenticated()")
  public void delete(@PathVariable long id, Principal me) {
    jdbc.update("DELETE FROM orders WHERE id = ? AND owner = ?", id, me.getName());
  }
}
