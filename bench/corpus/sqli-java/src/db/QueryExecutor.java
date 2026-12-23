package db;

import java.sql.*;

public class QueryExecutor {
    private Connection conn;

    public QueryExecutor(Connection conn) {
        this.conn = conn;
    }

    public ResultSet searchUsers(String query) throws SQLException {
        String sql = "SELECT id, name, email FROM users WHERE name LIKE '%"
                   + query + "%'";
        Statement stmt = conn.createStatement();
        return stmt.executeQuery(sql);
    }

    public void findByName(String query) throws SQLException {
        String sql = "SELECT id, name, email FROM users WHERE name LIKE ?";
        PreparedStatement ps = conn.prepareStatement(sql);
        ps.setString(1, "%" + query + "%");
        ps.executeQuery();
    }
}
