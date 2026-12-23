package db;

import java.sql.*;

public class QueryExecutor {
    private Connection conn;

    public QueryExecutor(Connection conn) {
        this.conn = conn;
    }

    /** Search users by name. */
    public ResultSet searchUsers(String query) throws SQLException {
        String sql = "SELECT id, name, email FROM users WHERE name LIKE ?";
        PreparedStatement stmt = conn.prepareStatement(sql);
        stmt.setString(1, "%" + query + "%");
        return stmt.executeQuery();
    }
}
