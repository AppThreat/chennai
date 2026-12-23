package shop

import java.sql.Connection
import javax.sql.DataSource
import org.springframework.web.bind.annotation.GetMapping
import org.springframework.web.bind.annotation.RequestParam
import org.springframework.web.bind.annotation.RestController

@RestController
class OrderController(private val dataSource: DataSource) {

    @GetMapping("/orders")
    fun orders(@RequestParam customer: String): List<String> {
        dataSource.connection.use { connection ->
            return find(connection, customer)
        }
    }

    private fun find(connection: Connection, customer: String): List<String> {
        val query = "SELECT title FROM orders WHERE customer = ?"
        val statement = connection.prepareStatement(query)
        statement.setString(1, customer)
        val rows = statement.executeQuery()
        val titles = mutableListOf<String>()
        while (rows.next()) {
            titles.add(rows.getString(1))
        }
        return titles
    }
}
