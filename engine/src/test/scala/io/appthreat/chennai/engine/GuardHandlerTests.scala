package io.appthreat.chennai.engine

import io.appthreat.chennai.engine.handlers.{CallHandler, GuardHandler, Guards}
import io.appthreat.dataflowengineoss.language.Path
import io.appthreat.x2cpg.passes.controlflow.CfgCreationPass
import io.appthreat.x2cpg.passes.controlflow.cfgdominator.CfgDominatorPass
import io.appthreat.x2cpg.passes.controlflow.codepencegraph.CdgPass
import io.circe.{parser, Json}
import io.shiftleft.codepropertygraph.generated.nodes.*
import io.shiftleft.codepropertygraph.generated.{Cpg, EdgeTypes}
import io.shiftleft.semanticcpg.language.*
import io.shiftleft.semanticcpg.testing.MockCpg
import org.scalatest.matchers.should.Matchers
import org.scalatest.wordspec.AnyWordSpec
import overflowdb.BatchedUpdate.DiffGraphBuilder

/** The facts that [[GuardHandler]] reads from a graph. Each test builds the syntax tree of one
  * function and lets the passes of x2cpg add its control flow, dominators and control dependence.
  */
class GuardHandlerTests extends AnyWordSpec with Matchers:

  /** An expression or a statement of the function `f` of `a.c`. */
  private enum Code:
    case Name(name: String, line: Int)
    case Text(code: String, line: Int)
    case Op(name: String, code: String, line: Int, arguments: List[Code])
    case If(line: Int, condition: Code, body: List[Code])
    case While(line: Int, condition: Code, body: List[Code])
    case Break(line: Int)
    case Goto(line: Int, label: String)
    case Label(line: Int, name: String)
    case Return(line: Int)

  import Code.*

  private def call(name: String, code: String, line: Int, arguments: Code*) =
      Op(name, code, line, arguments.toList)

  private def graph(statements: Code*): Cpg =
    val cpg = MockCpg()
        .withMetaData("NEWC", List("base"))
        .withFile("a.c")
        .withCustom { (diff: DiffGraphBuilder, cpg: Cpg) =>
          val method = NewMethod().name("f").fullName("f").filename("a.c").lineNumber(1).order(1)
          val body   = NewBlock().code("{}").order(1).argumentIndex(1)
          val exit   = NewMethodReturn().code("RET").order(2)
          List(method, body, exit).foreach(diff.addNode)
          diff.addEdge(method, body, EdgeTypes.AST)
          diff.addEdge(method, exit, EdgeTypes.AST)
          diff.addEdge(method, cpg.file.name("a.c").head, EdgeTypes.SOURCE_FILE)

          def add(code: Code, parent: NewNode, order: Int): NewNode =
            val node: NewNode = code match
              case Name(name, line) =>
                  NewIdentifier().name(name).code(name).lineNumber(line).order(order)
                      .argumentIndex(order)
              case Text(text, line) =>
                  NewLiteral().code(text).lineNumber(line).order(order).argumentIndex(order)
              case Op(name, text, line, _) =>
                  NewCall().name(name).methodFullName(name).code(text).lineNumber(line)
                      .order(order).argumentIndex(order)
              case If(line, _, _) =>
                  NewControlStructure().controlStructureType("IF").code("if").lineNumber(line)
                      .order(order).argumentIndex(order)
              case While(line, _, _) =>
                  NewControlStructure().controlStructureType("WHILE").code("while").lineNumber(line)
                      .order(order).argumentIndex(order)
              case Break(line) =>
                  NewControlStructure().controlStructureType("BREAK").code("break;").lineNumber(
                    line
                  )
                      .order(order).argumentIndex(order)
              case Goto(line, label) =>
                  NewControlStructure().controlStructureType("GOTO").code(s"goto $label;")
                      .lineNumber(line).order(order).argumentIndex(order)
              case Label(line, name) =>
                  NewJumpTarget().name(name).code(s"$name:").lineNumber(line).order(order)
                      .argumentIndex(order)
              case Return(line) =>
                  NewReturn().code("return").lineNumber(line).order(order).argumentIndex(order)
            diff.addNode(node)
            diff.addEdge(parent, node, EdgeTypes.AST)
            code match
              case Op(_, _, _, arguments) =>
                  arguments.zipWithIndex.foreach { (a, i) =>
                      diff.addEdge(node, add(a, node, i + 1), EdgeTypes.ARGUMENT)
                  }
              case _: (If | While) =>
                  val (line, condition, statements) = code match
                    case If(l, c, b)    => (l, c, b)
                    case While(l, c, b) => (l, c, b)
                    case _              => throw new IllegalStateException
                  diff.addEdge(node, add(condition, node, 1), EdgeTypes.CONDITION)
                  val inner = NewBlock().code("{}").lineNumber(line).order(2).argumentIndex(2)
                  diff.addNode(inner)
                  diff.addEdge(node, inner, EdgeTypes.AST)
                  statements.zipWithIndex.foreach((s, i) => add(s, inner, i + 1))
              case _ =>
            node
          end add

          statements.zipWithIndex.foreach((s, i) => add(s, body, i + 1))
        }
        .cpg
    new CfgCreationPass(cpg).createAndApply()
    new CfgDominatorPass(cpg).createAndApply()
    new CdgPass(cpg).createAndApply()
    cpg
  end graph

  private val p = Name("p", 2)

  private def isNull(line: Int) =
      call("<operator>.equals", "p == NULL", line, Name("p", line), Name("NULL", line))

  private def use(line: Int) = call("use", "use(p)", line, Name("p", line))

  private def checkedAt(cpg: Cpg, line: Int): Option[Int] =
    val request = s"""{"records":[{"kind":"null","file":"a.c","line":$line,"name":"p"}]}"""
    GuardHandler.command(cpg, parser.parse(request).toOption.get.hcursor).toOption
        .flatMap(_.hcursor.downField("checks").downArray.focus)
        .flatMap(_.asNumber.flatMap(_.toInt))

  private def facts(cpg: Cpg): Json =
      new Guards(cpg).facts(Path(List(
        cpg.identifier.name("x").lineNumber(1).head,
        cpg.call.name("use").head
      )))

  private def guards(json: Json): List[Json] =
      json.hcursor.downField("guards").values.map(_.toList).getOrElse(Nil)

  /** What the first call of the first guard says where the sink is reached. */
  private def holds(json: Json): Option[Boolean] =
      guards(json).head.hcursor.downField("calls").downArray.get[Boolean]("holds").toOption

  private val read = call(
    "<operator>.assignment",
    "x = input()",
    1,
    Name("x", 1),
    call("input", "input()", 1)
  )

  private def test(line: Int) = call("ok", "ok(x)", line, Name("x", line))

  private def sink(line: Int) = call("use", "use(x)", line, Name("x", line))

  "A check for NULL" should:
    "count when it returns before the use" in:
      checkedAt(graph(If(2, isNull(2), List(Return(2))), use(3)), 3) shouldBe Some(2)

    "not count when the pointer gets a value after it" in:
      val again =
          call("<operator>.assignment", "p = next()", 3, Name("p", 3), call("next", "next()", 3))
      checkedAt(graph(If(2, isNull(2), List(Return(2))), again, use(4)), 4) shouldBe None

    "not count at the label that it jumps to" in:
      val jump = If(2, isNull(2), List(Goto(2, "fail")))
      checkedAt(graph(jump, use(3), Label(4, "fail"), use(5)), 5) shouldBe None
      checkedAt(graph(jump, use(3), Label(4, "fail"), use(5)), 3) shouldBe Some(2)

    "not count after the loop that it breaks out of" in:
      val loop = While(2, Name("more", 2), List(If(3, isNull(3), List(Break(3))), use(4)))
      checkedAt(graph(loop, use(5)), 5) shouldBe None
      checkedAt(graph(loop, use(5)), 4) shouldBe Some(3)

    "not count when it does not leave" in:
      checkedAt(graph(If(2, isNull(2), List(call("log", "log()", 2))), use(3)), 3) shouldBe None

    "not count when there is none" in:
      checkedAt(graph(call("log", "log(p)", 2, p), use(3)), 3) shouldBe None

  "The guards of a path" should:
    "say that a call was true in the body of its condition" in:
      val json = facts(graph(read, If(2, test(2), List(sink(3)))))
      guards(json).map(_.hcursor.get[Int]("line").toOption) shouldBe List(Some(2))
      holds(json) shouldBe Some(true)

    "say that a call was false after the body that returns" in:
      val json = facts(graph(read, If(2, test(2), List(Return(2))), sink(3)))
      holds(json) shouldBe Some(false)

    "say that a negated call was true after the body that returns" in:
      val not  = call("<operator>.logicalNot", "!ok(x)", 2, test(2))
      val json = facts(graph(read, If(2, not, List(Return(2))), sink(3)))
      holds(json) shouldBe Some(true)

    "leave out a condition that the sink does not depend on" in:
      val json = facts(graph(read, If(2, test(2), List(call("log", "log()", 2))), sink(3)))
      guards(json) shouldBe empty

    "give the fixed text before the value" in:
      val url = call(
        "<operator>.addition",
        "\"https://a.example/\" + x",
        2,
        Text("\"https://a.example/\"", 2),
        Name("x", 2)
      )
      val json = facts(graph(read, call("use", "use(\"https://a.example/\" + x)", 2, url)))
      json.hcursor.downField("starts").downArray.get[String]("text").toOption shouldBe
          Some("https://a.example/")

    "give the fixed text before a value that is one part of the text" in:
      val url = call(
        "<operator>.addition",
        "\"https://a.example/\" + x",
        2,
        Text("\"https://a.example/\"", 2),
        Name("x", 2)
      )
      val cpg = graph(read, call("use", "use(\"https://a.example/\" + x)", 2, url))
      val json = new Guards(cpg).facts(Path(List(
        cpg.identifier.name("x").lineNumber(1).head,
        cpg.identifier.name("x").lineNumber(2).head
      )))
      json.hcursor.downField("starts").downArray.get[String]("text").toOption shouldBe
          Some("https://a.example/")

  private def textAround(sink: Code, value: String): Json =
    val text  = Text("\"https://a.example/ says \"", 2)
    val whole = call("<operator>.addition", "\"https://a.example/ says \" + get(x)", 2, text, sink)
    val cpg   = graph(read, call("log", "log(...)", 2, whole))
    new Guards(cpg).facts(Path(List(
      cpg.identifier.name(value).lineNumber(2).head,
      cpg.call.name("get").head
    )))

  "The text around a call" should:
    "not be taken for the start of what the call takes" in:
      val json = textAround(call("get", "get(x)", 2, Name("x", 2)), "x")
      json.hcursor.downField("starts").downArray.get[String]("text").toOption shouldBe Some("")

  private def assign(name: String, value: String, line: Int) =
      call("<operator>.assignment", s"$name = $value", line, Name(name, line), Text(value, line))

  /** The values of the first argument of `use`, and whether it can have no other. */
  private def argumentOf(cpg: Cpg): (List[String], Boolean) =
    val json = CallHandler.command(cpg, parser.parse("""{"names":["use"]}""").toOption.get.hcursor)
    val argument = json.toOption.get.hcursor.downField("calls").downArray
        .downField("arguments").downArray
    (
      argument.get[List[String]]("values").toOption.get.sorted,
      argument.get[Boolean]("complete").toOption.get
    )

  "The values of a call" should:
    "come through a variable" in:
      argumentOf(graph(assign("x", "\"des\"", 2), sink(3))) shouldBe (List("des"), true)

    "be the last ones that the variable got" in:
      argumentOf(graph(assign("x", "\"des\"", 2), assign("x", "\"aes\"", 3), sink(4))) shouldBe
          (List("aes"), true)

    "be all that the variable can have" in:
      val other = If(3, Name("old", 3), List(assign("x", "\"des\"", 3)))
      argumentOf(graph(assign("x", "\"aes\"", 2), other, sink(4))) shouldBe
          (List("aes", "des"), true)

    "not be complete when a call makes one" in:
      argumentOf(graph(read, sink(3)))._2 shouldBe false

  /** The facts about `use(b)`, where `write` puts something into the memory of `b` first. */
  private def buffer(write: Code): Json =
    val made = call(
      "<operator>.assignment",
      "b = \"\"",
      2,
      Name("b", 2),
      Text("\"\"", 2)
    )
    val cpg = graph(read, made, write, call("use", "use(b)", 4, Name("b", 4)))
    new Guards(cpg).facts(Path(List(
      cpg.identifier.name("x").lineNumber(1).head,
      cpg.identifier.name("b").lineNumber(4).head,
      cpg.call.name("use").head
    )))

  private def origin(json: Json): Json = json.hcursor.downField("origin").focus.get

  "The memory that a C function writes to" should:
    "not count as made by the program when input is written to it" in:
      val copy   = call("strcat", "strcat(b, x)", 3, Name("b", 3), Name("x", 3))
      val format = Text("\"ping %s\"", 3)
      val print = call(
        "snprintf",
        "snprintf(b, 9, \"ping %s\", x)",
        3,
        Name("b", 3),
        Text("9", 3),
        format,
        Name("x", 3)
      )
      List(copy, print).foreach(write =>
          origin(buffer(write)).asArray.exists(_.nonEmpty) shouldBe true
      )

    "not be known when another function gets it" in:
      origin(buffer(call("fill", "fill(b)", 3, Name("b", 3)))) shouldBe Json.Null

    "count as made by the program when only fixed text and numbers are written to it" in:
      val copy   = call("strcpy", "strcpy(b, \"ls\")", 3, Name("b", 3), Text("\"ls\"", 3))
      val length = call("strlen", "strlen(b)", 3, Name("b", 3))
      List(copy, length).foreach(write => origin(buffer(write)) shouldBe Json.arr())

  "A comparison of C" should:
    val compare = call("strcmp", "strcmp(x, \"ls\")", 2, Name("x", 2), Text("\"ls\"", 2))
    def proves(condition: Code): Option[String] =
        guards(facts(graph(read, If(2, condition, List(sink(3)))))).headOption
            .flatMap(_.hcursor.get[String]("proves").toOption)
    def zero(operator: String, sign: String) =
        call(operator, s"strcmp(x, \"ls\") $sign 0", 2, compare, Text("0", 2))

    "prove the value where it gives 0" in:
      proves(zero("<operator>.equals", "==")) shouldBe defined
      proves(call("<operator>.logicalNot", "!strcmp(x, \"ls\")", 2, compare)) shouldBe defined

    "prove nothing where it gives something else" in:
      proves(zero("<operator>.notEquals", "!=")) shouldBe None
      proves(compare) shouldBe None
end GuardHandlerTests
