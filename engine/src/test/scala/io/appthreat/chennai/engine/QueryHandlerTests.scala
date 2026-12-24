package io.appthreat.chennai.engine

import io.appthreat.chennai.engine.handlers.QueryHandler
import io.shiftleft.codepropertygraph.generated.EdgeTypes
import io.shiftleft.codepropertygraph.generated.nodes.{NewCall, NewConfigFile, NewMethod, NewTag}
import io.shiftleft.semanticcpg.testing.MockCpg
import org.scalatest.matchers.should.Matchers
import org.scalatest.wordspec.AnyWordSpec

class QueryHandlerTests extends AnyWordSpec with Matchers:

  private val cpg =
      MockCpg()
          .withMetaData("C", List("base"))
          .withFile("a.c")
          .withMethod("main", external = false, fileName = "a.c")
          .withMethod("strlen", external = true, fileName = "")
          .cpg

  "QueryHandler" should:
    "page the files table with column metadata" in:
      val json = QueryHandler.query(cpg, "files", None, 0, 100)
      json.hcursor.get[String]("title").toOption shouldBe Some("Files")
      json.hcursor.downField("columns").as[List[String]].toOption shouldBe Some(List(
        "File",
        "Methods"
      ))
      json.hcursor.get[Int]("total").toOption shouldBe Some(1)

    "list all methods with file/line columns" in:
      val json = QueryHandler.query(cpg, "methods", None, 0, 100)
      json.hcursor.get[Int]("total").toOption shouldBe Some(2)
      json.hcursor.downField("columns").as[List[String]].toOption shouldBe
          Some(List("Name", "Full Name", "File", "Line Count"))

    "filter external methods" in:
      val json = QueryHandler.query(cpg, "externalMethods", None, 0, 100)
      json.hcursor.get[Int]("total").toOption shouldBe Some(1)

    "filter internal methods" in:
      val json = QueryHandler.query(cpg, "internalMethods", None, 0, 100)
      json.hcursor.get[Int]("total").toOption shouldBe Some(1)

    "honour offset and limit" in:
      val json = QueryHandler.query(cpg, "methods", None, 1, 1)
      json.hcursor.get[Int]("offset").toOption shouldBe Some(1)
      json.hcursor.downField("rows").values.map(_.size) shouldBe Some(1)
      json.hcursor.get[Int]("total").toOption shouldBe Some(2)

    "aggregate distinct tag names with counts" in:
      val json = QueryHandler.query(cpg, "tagNames", None, 0, 100)
      json.hcursor.downField("columns").as[List[String]].toOption shouldBe Some(List(
        "Tag",
        "Count"
      ))
      // MockCpg has no tags, so the vocabulary is empty but the shape is still valid.
      json.hcursor.get[Int]("total").toOption shouldBe Some(0)

    "filter config files by name, as the TUI's check for a CycloneDX config does" in:
      val withConfigs =
          MockCpg()
              .withMetaData("JAVA", List("base"))
              .withCustom { (graph, _) =>
                graph.addNode(NewConfigFile().name("app/bom.cdx.json").content("{}"))
                graph.addNode(NewConfigFile().name("app/pom.xml").content("<project/>"))
              }
              .cpg
      def total(pattern: Option[String]) =
          QueryHandler.query(withConfigs, "configFiles", pattern, 0, 1).hcursor.get[Int]("total")
      total(Some(".*cdx\\.json")).toOption shouldBe Some(1)
      total(None).toOption shouldBe Some(2)

    "name the nearest entry point that calls the code at a place" in:
      def method(name: String, from: Int, to: Int) =
          NewMethod().name(name).fullName(name).filename("src/a.js").isExternal(false)
              .lineNumber(Integer.valueOf(from)).lineNumberEnd(Integer.valueOf(to))
      val graph =
          MockCpg()
              .withMetaData("JAVASCRIPT", List("base"))
              .withCustom { (graph, _) =>
                val (route, helper, inner, unused) =
                    (method("route", 1, 5), method("helper", 10, 20), method("inner", 12, 14), method("unused", 30, 40))
                val tag = NewTag().name("framework-route").value("")
                graph.addEdge(route, tag, EdgeTypes.TAGGED_BY)
                for (caller, callee) <- List(route -> helper, helper -> inner, inner -> helper) do
                  val call = NewCall().name(callee.name).methodFullName(callee.name)
                  graph.addEdge(caller, call, EdgeTypes.AST)
                  graph.addEdge(caller, call, EdgeTypes.CONTAINS)
                  graph.addEdge(call, callee, EdgeTypes.CALL)
                graph.addNode(unused)
                // Files with the same name in two directories, and a function that starts later.
                for (file, from) <- List("server.js" -> 1, "api/server.js" -> 2) do
                  val handler = method(s"in $file", from, 9).filename(file)
                  graph.addEdge(handler, NewTag().name("framework-route").value(""), EdgeTypes.TAGGED_BY)
              }
              .cpg
      QueryHandler.entriesOf(
        graph,
        List("server.js:3", "src/a.js:3", "a.js:11", "src/a.js:13", "src/a.js:35", "src/b.js:3", "src/a.js:x", "")
      ) shouldBe List(
        ("server.js:3", "in server.js", 0),
        ("src/a.js:3", "route", 0),
        ("a.js:11", "route", 1),
        ("src/a.js:13", "route", 2)
      )

    "reject unknown kinds" in:
      an[IllegalArgumentException] should be thrownBy QueryHandler.query(cpg, "bogus", None, 0, 10)
end QueryHandlerTests
