package io.appthreat.chennai.engine

import io.appthreat.chennai.engine.handlers.AccessHandler
import io.circe.Json
import io.shiftleft.codepropertygraph.generated.Cpg
import org.scalatest.matchers.should.Matchers
import org.scalatest.wordspec.AnyWordSpec

/** The routes that `access` reads from the graphs of small applications. */
class AccessHandlerTests extends AnyWordSpec with Matchers:

  import GraphSketch.*
  import GraphSketch.Node.*

  private def access(cpg: Cpg): Json = AccessHandler.command(cpg, None, None)

  private def routes(json: Json): List[Json] =
      json.hcursor.downField("routes").values.map(_.toList).getOrElse(Nil)

  private def path(route: Json) = route.hcursor.get[String]("path").toOption

  private def protections(route: Json): List[String] =
      route.hcursor.downField("protections").values.toList.flatten
          .flatMap(_.hcursor.get[String]("name").toOption)

  private def app(line: Int) = Name("app", line)

  private def register(line: Int, verb: String, path: String, functions: Node*) =
      Call(
        verb,
        s"app.$verb($path)",
        line,
        app(line) :: Text(s"\"$path\"", line) :: functions.toList
      )

  /** A call without its object first is numbered from 1, so the object gets the index 0. */
  private def express(statements: Node*): Cpg =
    val setUp = List(
      Call("require", "require('express')", 1, List(Name("this", 1), Text("\"express\"", 1))),
      Call(
        "<operator>.assignment",
        "app = express()",
        2,
        List(app(2), Call("express", "express()", 2, Nil))
      )
    )
    val cpg = graph(
      "JSSRC",
      Function(":program", "server.js", setUp ++ statements, "server.js::program"),
      Function(
        "login",
        "server.js",
        List(Call("next", "next()", 31, Nil)),
        "server.js::program:login",
        parameters = List("req", "res", "next"),
        line = 30
      ),
      Function(
        "show",
        "server.js",
        List(Return(41)),
        "server.js::program:show",
        parameters = List("req", "res"),
        line = 40
      )
    )
    // The object of a call is its argument 0.
    val diff = overflowdb.BatchedUpdate.DiffGraphBuilder()
    import io.shiftleft.semanticcpg.language.*
    cpg.call.filter(c => c.argument.l.headOption.exists(a => a.code == "app" || a.code == "this"))
        .filterNot(_.name.startsWith("<operator")).l.foreach(c =>
            c.argument.l.foreach(a =>
                diff.setNodeProperty(
                  a.asInstanceOf[overflowdb.Node],
                  "ARGUMENT_INDEX",
                  Int.box(a.argumentIndex - 1)
                )
            )
        )
    overflowdb.BatchedUpdate.applyDiff(cpg.graph, diff)
    cpg
  end express

  "access on Express" should:
    "apply use to the routes registered after it below its path" in:
      val cpg = express(
        register(3, "get", "/admin/early", Ref("server.js::program:show", 3)),
        Call(
          "use",
          "app.use('/admin', login)",
          4,
          List(app(4), Text("\"/admin\"", 4), Ref("server.js::program:login", 4))
        ),
        register(5, "get", "/admin/late", Ref("server.js::program:show", 5)),
        register(6, "get", "/adminx", Ref("server.js::program:show", 6))
      )
      val found = routes(access(cpg)).map(r => path(r).get -> protections(r)).toMap
      found("/admin/early") shouldBe Nil
      found("/admin/late") shouldBe List("login")
      found("/adminx") shouldBe Nil

    "list the middleware of a route and leave the handler out" in:
      val cpg = express(
        register(
          3,
          "get",
          "/a",
          Ref("server.js::program:login", 3),
          Ref("server.js::program:show", 3)
        )
      )
      val List(route) = routes(access(cpg))
      protections(route) shouldBe List("login")
      route.hcursor.get[String]("method").toOption shouldBe Some("GET")

  "access on Spring" should:
    "take the annotations of the class and its path" in:
      val cpg = graph(
        "JAVASRC",
        Function(
          "delete",
          "Admin.java",
          List(Return(9)),
          "Admin.delete",
          annotations = List("@DeleteMapping(\"/users/{id}\")"),
          className = "Admin",
          typeAnnotations =
              List("@RequestMapping(\"/admin\")", "@PreAuthorize(\"hasRole('ADMIN')\")")
        )
      )
      val List(route) = routes(access(cpg))
      path(route) shouldBe Some("/admin/users/{id}")
      route.hcursor.get[String]("method").toOption shouldBe Some("DELETE")
      protections(route) shouldBe List("PreAuthorize")

  "access on Flask" should:
    "list every decorator of a route" in:
      val cpg = graph(
        "PYTHONSRC",
        Function(
          "order",
          "app.py",
          List(Return(5)),
          annotations = List("@app.route(\"/o/<oid>\", methods=[\"DELETE\"])", "@audited")
        )
      )
      val List(route) = routes(access(cpg))
      path(route) shouldBe Some("/o/<oid>")
      route.hcursor.get[String]("method").toOption shouldBe Some("DELETE")
      protections(route) shouldBe List("audited")

  "access" should:
    "say that it recognised no route rather than that nothing is protected" in:
      val json = access(graph("PYTHONSRC", Function("f", "a.py", List(Return(2)))))
      routes(json) shouldBe empty
      json.hcursor.downField("unknown").downArray.as[String].toOption.get should
          startWith("no route was recognised")
end AccessHandlerTests
