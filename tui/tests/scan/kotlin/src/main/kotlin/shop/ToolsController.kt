package shop

import java.io.File
import java.net.URI
import java.sql.Connection
import javax.naming.InitialContext
import javax.sql.DataSource
import org.springframework.web.bind.annotation.GetMapping
import org.springframework.web.bind.annotation.RequestParam
import org.springframework.web.bind.annotation.RestController

@RestController
class ToolsController(private val dataSource: DataSource) {

    @GetMapping("/ping")
    fun ping(@RequestParam host: String): Int {
        val process = Runtime.getRuntime().exec("ping -c 1 " + host) // scan: command-injection
        return process.waitFor()
    }

    @GetMapping("/user")
    fun user(@RequestParam name: String): Int {
        val statement = dataSource.connection.createStatement()
        return statement.executeUpdate("DELETE FROM users WHERE name = '$name'") // scan: sql-injection
    }

    @GetMapping("/user-bound")
    fun userBound(@RequestParam name: String): Int {
        val statement = dataSource.connection.prepareStatement("DELETE FROM users WHERE name = ?")
        statement.setString(1, name)
        return statement.executeUpdate()
    }

    @GetMapping("/lookup")
    fun lookup(@RequestParam name: String): String {
        return InitialContext().lookup(name).toString() // scan: jndi-injection
    }

    @GetMapping("/file")
    fun file(@RequestParam name: String): String {
        return File("/srv/files/" + name).readText() // scan: path-traversal
    }

    @GetMapping("/file-checked")
    fun fileChecked(@RequestParam name: String): String {
        val file = File("/srv/files/" + name).canonicalFile
        if (!file.path.startsWith("/srv/files/")) {
            return ""
        }
        return file.readText()
    }
}
