package io.appthreat.chennai.engine

import io.appthreat.chennai.engine.handlers.{EvalResults, GraphHandler}
import io.circe.Json
import io.shiftleft.codepropertygraph.generated.EdgeTypes
import io.shiftleft.codepropertygraph.generated.nodes.{NewCall, NewMethod, StoredNode}
import io.shiftleft.semanticcpg.testing.MockCpg
import org.scalatest.matchers.should.Matchers
import org.scalatest.wordspec.AnyWordSpec

class GraphHandlerTests extends AnyWordSpec with Matchers:

  private val cpg =
      MockCpg()
          .withMetaData("JAVA", List("base"))
          .withCustom { (diff, _) =>
            def method(name: String) =
                NewMethod().name(name).fullName(s"a.$name").filename("a.java").isExternal(false)
                    .lineNumber(Integer.valueOf(3))
            val (main, helper) = (method("main"), method("helper"))
            val call = NewCall().name("helper").code("helper()").methodFullName("a.helper")
            diff.addNode(main).addNode(helper).addNode(call)
            diff.addEdge(main, call, EdgeTypes.AST)
            diff.addEdge(main, call, EdgeTypes.CONTAINS)
            diff.addEdge(call, helper, EdgeTypes.CALL)
          }
          .cpg

  private def nodes(kind: String): Iterator[StoredNode] =
      GraphHandler.nodesOf(cpg, kind, None).fold(e => fail(e), identity)

  private def edges(graph: Json): List[(String, String, String)] =
    val labels = graph.hcursor.downField("nodes").values.get.map(n =>
        n.hcursor.get[String]("id").toOption.get -> n.hcursor.get[String]("label").toOption.get
    ).toMap
    graph.hcursor.downField("edges").values.get.toList.map { e =>
      def of(name: String) = e.hcursor.get[String](name).toOption.get
      (labels(of("from")), of("kind"), labels(of("to")))
    }

  "GraphHandler" should:
    "give the methods with a call between them" in:
      val graph = GraphHandler.graph(nodes("methods"), 10)
      edges(graph) shouldBe List(("main", "CALLS", "helper"))
      graph.hcursor.get[Boolean]("cut") shouldBe Right(false)
      val main = graph.hcursor.downField("nodes").values.get.head.hcursor
      main.get[String]("kind") shouldBe Right("method")
      main.get[String]("file") shouldBe Right("a.java")
      main.get[Int]("line") shouldBe Right(3)

    "give the atom's edges among the nodes of an expression's JSON" in:
      val json = Json.arr((nodes("methods") ++ nodes("calls")).map(n =>
          Json.obj("_label" -> Json.fromString(n.label), "id" -> Json.fromLong(n.id()))
      ).toSeq*)
      val found = GraphHandler.nodesOf(cpg, json).fold(e => fail(e), identity)
      edges(GraphHandler.graph(found, 10)).toSet shouldBe Set(
        ("main", "AST", "helper"),
        ("main", "CONTAINS", "helper"),
        ("main", "CALLS", "helper"),
        ("helper", "CALL", "helper")
      )

    "say when nodes were left out" in:
      GraphHandler.graph(nodes("methods"), 1).hcursor.get[Boolean]("cut") shouldBe Right(true)

    "say that a result which is not nodes has no graph" in:
      val names = Json.arr(Json.fromString("main"))
      GraphHandler.nodesOf(cpg, names).left.map(_.contains("not nodes")) shouldBe Left(true)
      GraphHandler.nodesOf(cpg, "overlays", None).isLeft shouldBe true

    "give a list of nothing an empty graph" in:
      GraphHandler.nodesOf(cpg, Json.arr()).map(_.toList) shouldBe Right(Nil)

  "EvalResults" should:
    "keep the latest results within its bounds" in:
      val results = EvalResults(maxEntries = 2, maxChars = 10)
      results.put("a", "[1]")
      results.put("b", "[2]")
      results.put("c", "[3]")
      results.get("a") shouldBe None
      results.get("b").isDefined shouldBe true
      results.put("d", "[1,2,3,4,5,6]")
      results.get("c") shouldBe None
      results.get("d").isDefined shouldBe true
      results.clear()
      results.get("d") shouldBe None
end GraphHandlerTests
