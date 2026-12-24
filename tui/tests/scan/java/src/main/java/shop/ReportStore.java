package shop;

import java.sql.Connection;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.Map;

public class ReportStore {
    private static final Map<String, String> COLUMNS = Map.of("name", "customer", "date", "created");

    private final Connection connection;

    public ReportStore(Connection connection) {
        this.connection = connection;
    }

    public void sorted(String by) throws SQLException {
        Statement statement = connection.createStatement();
        String column = COLUMNS.getOrDefault(by, "customer");
        statement.executeQuery("SELECT * FROM orders ORDER BY " + column);
    }

    public void sortedEither(String by) throws SQLException {
        Statement statement = connection.createStatement();
        String column = COLUMNS.getOrDefault(by, by);
        statement.executeQuery("SELECT * FROM orders ORDER BY " + column); // scan: sql-injection
    }
}
