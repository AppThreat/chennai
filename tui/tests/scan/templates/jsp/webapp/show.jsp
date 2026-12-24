<%@ taglib prefix="c" uri="http://java.sun.com/jsp/jstl/core" %>
<p>${user}</p> <%-- scan: cross-site-scripting --%>
<p><c:out value="${user}"/></p>
<p>${fn:escapeXml(user)}</p>
<p>${site}</p>
<p><%= request.getParameter("q") %></p> <%-- scan: cross-site-scripting --%>
<p>${param.tab}</p> <%-- scan: cross-site-scripting --%>
<p>${empty user}</p>
