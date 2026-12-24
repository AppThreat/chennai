package demo;

public class ShowServlet extends HttpServlet {
    protected void doGet(HttpServletRequest request, HttpServletResponse response) throws Exception {
        String user = request.getParameter("user");
        request.setAttribute("user", user);
        request.setAttribute("site", "Example");
        request.getRequestDispatcher("/show.jsp").forward(request, response);
    }
}
