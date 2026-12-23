package com.acme;

import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.Statement;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class UserController {
    private static final String GREETING = "Grüße, 世界";

    @GetMapping("/users")
    public String users(@RequestParam String name) throws Exception {
        lookup(name);
        return GREETING;
    }

    void lookup(String name) throws Exception {
        Connection connection = DriverManager.getConnection("jdbc:h2:mem:test");
        Statement statement = connection.createStatement();
        statement.executeQuery("SELECT * FROM users WHERE name = '" + name + "'");
    }
}
