package web;

import jakarta.servlet.http.HttpServlet;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.io.ObjectInputStream;
import java.util.List;

public class ImportServlet extends HttpServlet {

    @Override
    protected void doPost(HttpServletRequest request, HttpServletResponse response) throws IOException {
        ObjectInputStream input = new ObjectInputStream(request.getInputStream());
        try {
            List<?> rows = (List<?>) input.readObject();
            response.getWriter().println(rows.size());
        } catch (ClassNotFoundException e) {
            response.sendError(400);
        }
    }
}
