package io.appthreat.chennai.engine

import io.appthreat.chennai.engine.handlers.{
    FlowHandler,
    GuardHandler,
    Guards,
    SourceText,
    TraceHandler
}
import io.appthreat.dataflowengineoss.language.Path
import io.circe.{parser, Json}
import io.shiftleft.codepropertygraph.generated.Cpg
import io.shiftleft.semanticcpg.language.*
import org.scalatest.matchers.should.Matchers
import org.scalatest.wordspec.AnyWordSpec

/** What `trace`, `guards` with `name` and the checks of `flows` say about one function. */
class TraceHandlerTests extends AnyWordSpec with Matchers:

  import GraphSketch.*
  import GraphSketch.Node.*

  private def name(x: String, line: Int) = Name(x, line)

  private val read = Call(
    "<operator>.assignment",
    "x = input()",
    1,
    List(name("x", 1), Call("input", "input()", 1, Nil))
  )

  private def contains(line: Int) =
      Call("contains", "contains(x)", line, List(name("x", line)))

  private def abort(line: Int) = Call("abort", "abort(400)", line, List(Text("400", line)))

  private def concat(line: Int, parts: Node*) =
      Call("<operator>.addition", "concatenation", line, parts.toList)

  private def use(line: Int, argument: Node) =
      Call("use", "use(..)", line, List(argument), List("sql"))

  private def function(body: Node*): Cpg = graph("PYTHONSRC", Function("f", "a.py", body.toList))

  /** The trace of the path from the first `x` through the last one to `use`. */
  private def trace(cpg: Cpg): Json =
    val named = cpg.identifier.name("x").l.sortBy(_.lineNumber.map(_.toInt).getOrElse(0))
    val path  = Path(List(named.head, named.last, cpg.call.name("use").head))
    TraceHandler.traces(Guards(cpg), SourceText(cpg, None, None), List(path), all = false).head()

  private def steps(trace: Json): List[Json] =
      trace.hcursor.downField("steps").values.map(_.toList).getOrElse(Nil)

  private def text(json: Json, key: String): Option[String] = json.hcursor.get[String](key).toOption

  private def context(trace: Json, key: String): Option[String] =
      trace.hcursor.downField("sink").downField("context").get[String](key).toOption

  "A trace" should:
    "say that a value was decoded after its check" in:
      val decode = Call("unquote", "unquote(x)", 3, List(name("x", 3)))
      val json = trace(function(
        read,
        If(2, contains(2), List(abort(2))),
        use(3, concat(3, Text("\"/srv/\"", 3), decode))
      ))
      steps(json).map(text(_, "role")) shouldBe List(Some("change"), Some("check"))
      val List(change, check) = steps(json)
      text(change, "call") shouldBe Some("unquote")
      check.hcursor.get[Boolean]("holds").toOption shouldBe Some(false)
      check.hcursor.get[List[Int]]("changesAfter").toOption shouldBe Some(List(1))

    "not call a change before the check one after it" in:
      val strip = Call(
        "<operator>.assignment",
        "x = strip(x)",
        2,
        List(name("x", 2), Call("strip", "strip(x)", 2, List(name("x", 2))))
      )
      val cpg = function(read, strip, If(3, contains(3), List(abort(3))), use(4, name("x", 4)))
      val path = Path(List(
        cpg.identifier.name("x").l.head,
        cpg.call.name("strip").head,
        cpg.call.name("use").head
      ))
      val json = TraceHandler.traces(Guards(cpg), SourceText(cpg, None, None), List(path), false)
          .head()
      steps(json).map(text(_, "role")) shouldBe List(Some("check"), Some("change"))
      steps(json).head.hcursor.get[List[Int]]("changesAfter").toOption shouldBe Some(Nil)

    "give the quote that the value stands in" in:
      val json = trace(function(
        read,
        use(2, concat(2, Text("\"name = '\"", 2), name("x", 2), Text("\"'\"", 2)))
      ))
      context(json, "kind") shouldBe Some("sql")
      context(json, "before") shouldBe Some("name = '")
      context(json, "after") shouldBe Some("'")
      context(json, "quote") shouldBe Some("'")

    "give no quote for a number" in:
      val json = trace(function(read, use(2, concat(2, Text("\"id = \"", 2), name("x", 2)))))
      context(json, "before") shouldBe Some("id = ")
      context(json, "quote") shouldBe None

  "trace" should:
    "need a sink" in:
      val args = parser.parse("""{"sink":{"file":"a.py"}}""").toOption.get.hcursor
      TraceHandler.command(function(read), args, None, None).left.map(_.take(14)) shouldBe
          Left("trace requires")

    "fail when no call matches the sink" in:
      val args = parser.parse("""{"sink":{"name":"nothing"}}""").toOption.get.hcursor
      TraceHandler.command(function(read), args, None, None) shouldBe
          Left("no call matches the sink nothing")

  "guards by name" should:
    def ask(cpg: Cpg, args: String) =
        GuardHandler.command(cpg, parser.parse(args).toOption.get.hcursor).toOption.get.hcursor

    "give the condition of an early exit" in:
      val cpg       = function(read, If(2, contains(2), List(abort(2))), use(3, name("x", 3)))
      val call      = ask(cpg, """{"name":"use"}""").downField("calls").downArray
      val condition = call.downField("conditions").downArray
      condition.get[String]("code").toOption shouldBe Some("contains(x)")
      condition.get[Boolean]("holds").toOption shouldBe Some(false)

    "say that no call matched with an empty list" in:
      ask(function(read), """{"code":"use\\(.*"}""").get[Int]("total").toOption shouldBe Some(0)

    "need a pattern" in:
      val args = parser.parse("{}").toOption.get.hcursor
      GuardHandler.command(function(read), args).isLeft shouldBe true

  "The flows" should:
    def flow(cpg: Cpg, through: String) =
      val path = Path(List(
        cpg.identifier.name("x").l.head,
        cpg.call.name(through).head,
        cpg.call.name("use").head
      ))
      FlowHandler.toFlowSet("t", List(path), 0, 10, purlOnly = false, cpg = Some(cpg))
          .hcursor.downField("flows").downArray

    "not be mitigated by the name of a function" in:
      val clean = Call("clean_safe", "clean_safe(x)", 2, List(name("x", 2)))
      val cpg = graph(
        "PYTHONSRC",
        Function("f", "a.py", List(read, use(2, clean))),
        Function("clean_safe", "a.py", List(Return(10)), parameters = List("v"), line = 9)
      )
      val result = flow(cpg, "clean_safe")
      result.get[Boolean]("mitigated").toOption shouldBe Some(false)

    "be mitigated by a condition that proves the value" in:
      val digits = Call("isdigit", "x.isdigit()", 2, List(name("x", 2)))
      val cpg = function(
        read,
        If(2, Call("<operator>.logicalNot", "not x.isdigit()", 2, List(digits)), List(abort(2))),
        use(3, concat(3, Text("\"id = \"", 3), name("x", 3)))
      )
      val result = flow(cpg, "<operator>.addition")
      result.get[Boolean]("mitigated").toOption shouldBe Some(true)
      result.get[Int]("checks").toOption shouldBe Some(1)
end TraceHandlerTests
