package shop;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;

public class OrderStore {
    private final Connection connection;

    public OrderStore(Connection connection) {
        this.connection = connection;
    }

    public int remove(String customer) throws SQLException {
        Statement statement = connection.createStatement();
        String sql = "DELETE FROM orders WHERE customer = '" + customer + "'";
        return statement.executeUpdate(sql); // scan: sql-injection
    }

    public int removeBound(String customer) throws SQLException {
        PreparedStatement statement = connection.prepareStatement("DELETE FROM orders WHERE customer = ?");
        statement.setString(1, customer);
        return statement.executeUpdate();
    }

    public ResultSet all() throws SQLException {
        return connection.createStatement().executeQuery("SELECT * FROM orders");
    }
}
