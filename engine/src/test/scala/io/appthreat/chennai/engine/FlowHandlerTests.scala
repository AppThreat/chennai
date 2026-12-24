package io.appthreat.chennai.engine

import io.appthreat.chennai.engine.handlers.FlowHandler
import io.appthreat.dataflowengineoss.language.Path
import io.circe.parser
import io.shiftleft.codepropertygraph.generated.EdgeTypes
import io.shiftleft.codepropertygraph.generated.nodes.NewCall
import io.shiftleft.semanticcpg.language.*
import io.shiftleft.semanticcpg.testing.MockCpg
import overflowdb.BatchedUpdate.DiffGraphBuilder
import org.scalatest.matchers.should.Matchers
import org.scalatest.wordspec.AnyWordSpec

/** Exercises the argument plumbing and response shape of [[FlowHandler.flows]]. The reachability
  * computation itself needs a real data-flow overlay; here we use a tag-free [[MockCpg]] so the
  * preset enumerators short-circuit to empty, letting us assert the pagination/slicing contract
  * (offset, limit, capped, nextOffset) without standing up the dataflow engine.
  */
class FlowHandlerTests extends AnyWordSpec with Matchers:

  private val cpg =
      MockCpg()
          .withMetaData("JAVA", List("base"))
          .withFile("a.java")
          .withMethod("main", external = false, fileName = "a.java")
          .cpg

  // The REPL bridge is only consulted for `expr`/`source`+`sink` queries; preset and error-path
  // tests never touch it, so a null is safe and avoids embedding the REPL.
  private val noBridge: ReplBridge = null

  private def run(json: String): Either[String, io.circe.Json] =
      FlowHandler.flows(cpg, noBridge, parser.parse(json).toOption.get.hcursor)

  private def ok(json: String): io.circe.Json =
      run(json).getOrElse(fail(s"expected Right for $json"))

  "FlowHandler.flows" should:
    "echo offset/limit and report an empty, non-capped result for a preset on a tag-free atom" in:
      val c = ok("""{"preset":"reachables","take":10,"limit":5,"offset":0}""").hcursor
      c.get[Int]("total").toOption shouldBe Some(0)
      c.get[Int]("offset").toOption shouldBe Some(0)
      c.get[Int]("limit").toOption shouldBe Some(5)
      c.get[Boolean]("capped").toOption shouldBe Some(false)
      c.get[Option[Int]]("nextOffset").toOption.flatten shouldBe None
      c.downField("flows").values.map(_.size) shouldBe Some(0)

    "default the limit when not provided" in:
      ok("""{"preset":"dataflows"}""").hcursor.get[Int]("limit").toOption shouldBe Some(50)

    "accept sourceTags/sinkTags as a delimited string without error" in:
      val out = ok(
        """{"preset":"reachables","sinkTags":"sql|code-execution","sourceTags":"framework-input"}"""
      )
      out.hcursor.get[String]("title").toOption shouldBe Some("Reachable flows")

    "accept sinkTags as a JSON array" in:
      val out = ok("""{"preset":"dataflows","sinkTags":["sql","file-io"]}""")
      out.hcursor.get[String]("title").toOption shouldBe Some("Data flows")

    "reject a query with neither expr, preset, nor a source/sink pair" in:
      run("""{"source":"atom.tag.name(\"x\")"}""") shouldBe a[Left[?, ?]]

  "FlowHandler.toFlowSet" should:
    "keep flows that differ only in their file" in:
      val twins = MockCpg()
          .withMetaData("JAVA", List("base"))
          .withFile("a.java").withFile("b.java")
          .withMethod("run", external = false, fileName = "a.java")
          .withMethod("run", external = false, fileName = "b.java")
          .withCustom { (diff, cpg) =>
              cpg.method.l.zip(cpg.file.name("a.java", "b.java").l).foreach((m, f) =>
                  diff.addEdge(m, f, EdgeTypes.SOURCE_FILE)
              )
          }
          .cpg
      val paths = twins.method.l.map(m => Path(List(m, m)))
      paths.size shouldBe 2
      val flows = FlowHandler.toFlowSet("t", paths ++ paths, 0, 10, purlOnly = false)
      flows.hcursor.get[Int]("total").toOption shouldBe Some(2)

  "FlowHandler.sinkArgument" should:
    "name the argument a value enters the sink through, however deep it sits in it" in:
      def call(diff: DiffGraphBuilder, code: String, index: Int, name: Option[String] = None) =
        val c = NewCall().name(code).code(code).argumentIndex(index).argumentName(name)
        diff.addNode(c)
        c
      val g = MockCpg().withCustom { (diff, _) =>
        val sink   = call(diff, "sink", -1)
        val first  = call(diff, "first", 1)
        val inner  = call(diff, "inner", 7)
        val second = call(diff, "second", 2, Some("query"))
        val other  = call(diff, "other", 1)
        Seq(sink -> first, first -> inner, sink -> second).foreach((parent, child) =>
            diff.addEdge(parent, child, EdgeTypes.AST)
        )
      }.cpg
      def through(name: String) =
          FlowHandler.sinkArgument(Path(List(g.call.name(name).head, g.call.name("sink").head)))
      through("first") shouldBe Some((1, None))
      through("inner") shouldBe Some((1, None))
      through("second") shouldBe Some((2, Some("query")))
      through("other") shouldBe None
      val handedOn = List("other", "second", "other", "first", "sink").map(g.call.name(_).head)
      FlowHandler.sinkArgument(Path(handedOn)) shouldBe Some((2, Some("query")))
      FlowHandler.sinkArgument(Path(List(g.call.name("sink").head))) shouldBe None

  "FlowHandler.isNamed" should:
    "compare a call with plain names, receivers, classes and the start of a text" in:
      def call(name: String, code: String, fullName: String = "") =
          NewCall().name(name).code(code).methodFullName(fullName)
      val calls = List(
        call("get", "axios.get(url)"),
        call("get", "map.get(url)"),
        call("get", "myaxios.get(url)"),
        call("load", "yaml.load(text)", "org.yaml.snakeyaml.Yaml.load:<unresolvedSignature>(1)"),
        call("<init>", "new org.apache.HttpGet(url)"),
        call("<init>", "new Date(url)"),
        call("<operator>.addition", "\"redirect:\" + url"),
        call("<operator>.addition", "\"hello\" + url"),
        call("fetch", "fetch(url)")
      )
      val cpg = MockCpg().withCustom((diff, _) => calls.foreach(diff.addNode(_))).cpg
      val names = Seq("axios.get", "Yaml.load", "HttpGet", "\"redirect:", "fetch")
      cpg.call.filter(FlowHandler.isNamed(names)).code.toSet shouldBe Set(
        "axios.get(url)",
        "yaml.load(text)",
        "new org.apache.HttpGet(url)",
        "\"redirect:\" + url",
        "fetch(url)"
      )

  "FlowHandler.needsRepl" should:
    def needsRepl(json: String) = FlowHandler.needsRepl(parser.parse(json).toOption.get.hcursor)

    "send expressions and source/sink pairs to the REPL" in:
      needsRepl("""{"expr":"atom.call.reachableByFlows(atom.parameter)"}""") shouldBe true
      needsRepl("""{"source":"atom.parameter","sink":"atom.call"}""") shouldBe true
      needsRepl("""{"preset":"other","source":"atom.parameter","sink":"atom.call"}""") shouldBe true

    "compute the presets without it" in:
      needsRepl("""{}""") shouldBe false
      needsRepl("""{"preset":"reachables"}""") shouldBe false
      needsRepl("""{"preset":"sinks","sinkTags":"sql"}""") shouldBe false
      needsRepl(
        """{"preset":"cryptos","source":"atom.parameter","sink":"atom.call"}"""
      ) shouldBe false
      needsRepl("""{"source":"atom.parameter"}""") shouldBe false
end FlowHandlerTests
