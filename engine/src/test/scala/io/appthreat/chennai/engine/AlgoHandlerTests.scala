package io.appthreat.chennai.engine

import io.appthreat.chennai.engine.handlers.AlgoHandler
import io.circe.Json
import io.shiftleft.codepropertygraph.Cpg
import io.shiftleft.codepropertygraph.generated.EdgeTypes
import io.shiftleft.codepropertygraph.generated.nodes.{NewCall, NewFile, NewMethod, NewTag}
import io.shiftleft.semanticcpg.testing.MockCpg
import org.scalatest.matchers.should.Matchers
import org.scalatest.wordspec.AnyWordSpec

class AlgoHandlerTests extends AnyWordSpec with Matchers:

  /** A call graph of the given caller and callee names. The entry points carry a route tag. */
  private def graph(calls: List[(String, String)], entries: Set[String] = Set.empty): Cpg =
      MockCpg()
          .withMetaData("JAVA", List("base"))
          .withCustom { (diff, _) =>
            val file  = NewFile().name("a.java")
            val names = (calls.flatMap((a, b) => List(a, b)) ++ entries).distinct
            val methods = names.map { name =>
                name -> NewMethod().name(name).fullName(s"a.$name:void()").filename("a.java")
                    .isExternal(false)
            }.toMap
            diff.addNode(file)
            names.foreach(name => diff.addEdge(methods(name), file, EdgeTypes.SOURCE_FILE))
            entries.foreach { name =>
                diff.addEdge(
                  methods(name),
                  NewTag().name("framework-route").value(""),
                  EdgeTypes.TAGGED_BY
                )
            }
            calls.foreach { (caller, callee) =>
              val call = NewCall().name(callee).methodFullName(s"a.$callee:void()")
              diff.addEdge(methods(caller), call, EdgeTypes.AST)
              diff.addEdge(methods(caller), call, EdgeTypes.CONTAINS)
              diff.addEdge(call, methods(callee), EdgeTypes.CALL)
            }
          }
          .cpg

  private def run(cpg: Cpg, args: (String, Any)*): Either[String, Json] =
    val fields = args.map {
        case (key, value: Int) => key -> Json.fromInt(value)
        case (key, value)      => key -> Json.fromString(value.toString)
    }
    AlgoHandler.algo(cpg, Json.obj(fields*).hcursor)

  private def table(cpg: Cpg, args: (String, Any)*): Json =
      run(cpg, args*).fold(error => fail(error), identity)

  private def title(json: Json): String = json.hcursor.get[String]("title").toOption.get

  private def rows(json: Json): List[List[String]] =
      json.hcursor.downField("rows").values.get.toList.map { row =>
          row.asArray.get.toList.map(_.hcursor.get[String]("v").toOption.get)
      }

  private def path(cpg: Cpg, from: String, to: String, more: (String, Any)*): Json =
      table(cpg, (Seq("name" -> "shortest-path", "from" -> from, "to" -> to) ++ more)*)

  private def chain(json: Json): List[String] = rows(json).map(_(1))

  private val NoGate = "no single function is on every path"

  "shortest-path" should:
    val line = graph(List("a" -> "b", "b" -> "c"))

    "follow calls from the caller to the callee" in:
      val json = path(line, "a.a", "a.c")
      chain(json) shouldBe List("a", "b", "c")
      title(json) shouldBe "Shortest Path: a.a:void() → a.c:void() (2 calls)"

    "find no chain against the direction of the calls" in:
      val json = path(line, "a.c", "a.a")
      rows(json) shouldBe List(List("no call chain exists"))
      title(json) should include("no call chain exists")

    "not connect methods that only share a file or a callee" in:
      val shared = graph(List("left" -> "log", "right" -> "log"))
      rows(path(shared, "a.left", "a.right")) shouldBe List(List("no call chain exists"))
      rows(path(shared, "a.right", "a.left")) shouldBe List(List("no call chain exists"))

    "take the shorter of two chains" in:
      val two = graph(List("a" -> "b", "b" -> "c", "c" -> "end", "a" -> "x", "x" -> "end"))
      chain(path(two, "a.a", "a.end")) shouldBe List("a", "x", "end")

    "tell a chain beyond the depth limit from none at all" in:
      chain(path(line, "a.a", "a.c", "maxDepth" -> 2)) shouldBe List("a", "b", "c")
      val limited = path(line, "a.a", "a.c", "maxDepth" -> 1)
      rows(limited).head.head should include("depth limit of 1 call;")
      rows(limited).head.head should include("has 2")

    "search from all matches and name the pair that was found" in:
      val json = path(line, "a\\.[ab]:.*", "a.c")
      chain(json) shouldBe List("b", "c")
      title(json) shouldBe
          "Shortest Path: a.b:void() → a.c:void() (1 call; 'from' matched 2 methods and 'to' 1)"

    "report a name that matches nothing" in:
      run(line, "name" -> "shortest-path", "from" -> "a.nope", "to" -> "a.c") shouldBe
          Left("source method not found: a.nope")

  "dominators" should:
    def of(cpg: Cpg, to: String, more: (String, Any)*): List[String] =
        rows(table(cpg, (Seq("name" -> "dominators", "to" -> to) ++ more)*)).map(_(2))

    "give the chain that every path from one entry point takes" in:
      val cpg = graph(List("route" -> "guard", "guard" -> "sink"), Set("route"))
      of(cpg, "a.sink") shouldBe List("route", "guard")
      of(cpg, "a.route") shouldBe List(s"$NoGate (it is one of the entry points)")

    "keep a guard that all entry points pass" in:
      val cpg = graph(
        List(
          "one"   -> "guard",
          "two"   -> "guard",
          "guard" -> "left",
          "guard" -> "right",
          "left"  -> "sink",
          "right" -> "sink"
        ),
        Set("one", "two")
      )
      of(cpg, "a.sink") shouldBe List("guard")
      title(table(cpg, "name" -> "dominators")) should include("from 2 entry points")

    "not name a guard that only one of two paths passes" in:
      val cpg = graph(
        List("route" -> "guard", "guard" -> "sink", "route" -> "sink"),
        Set("route")
      )
      of(cpg, "a.sink") shouldBe List("route")
      val two = graph(List("one" -> "guard", "guard" -> "sink", "two" -> "sink"), Set("one", "two"))
      of(two, "a.sink") shouldBe List(NoGate)

    "handle recursion" in:
      val cpg = graph(List("route" -> "walk", "walk" -> "step", "step" -> "walk"), Set("route"))
      of(cpg, "a.step") shouldBe List("route", "walk")

    "list the immediate dominators and count the methods that are left out" in:
      val cpg  = graph(List("route" -> "guard", "guard" -> "sink", "dead" -> "sink"), Set("route"))
      val json = table(cpg, "name" -> "dominators")
      title(json) should include("no entry point reaches them: 1")
      rows(json).map(row => row(0) -> row(2)) shouldBe List(
        "guard" -> "a.route:void()",
        "sink"  -> "a.guard:void()",
        "route" -> s"$NoGate (entry point)"
      )

    "start from the methods that 'from' names" in:
      val cpg = graph(List("route" -> "guard", "guard" -> "sink"), Set("route"))
      of(cpg, "a.sink", "from" -> "a.guard") shouldBe List("guard")
      of(cpg, "a.route", "from" -> "a.guard") shouldBe List("no start method reaches it")

    "say that an atom without entry points needs 'from'" in:
      val cpg   = graph(List("a" -> "b"))
      val error = run(cpg, "name" -> "dominators").left.toOption.get
      error should include("no entry points")
      error should include("'from'")
      of(cpg, "a.b", "from" -> "a.a") shouldBe List("a")
end AlgoHandlerTests
