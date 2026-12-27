package io.appthreat.chennai.engine

import io.appthreat.x2cpg.passes.controlflow.CfgCreationPass
import io.appthreat.x2cpg.passes.controlflow.cfgdominator.CfgDominatorPass
import io.appthreat.x2cpg.passes.controlflow.codepencegraph.CdgPass
import io.shiftleft.codepropertygraph.generated.nodes.*
import io.shiftleft.codepropertygraph.generated.{Cpg, EdgeTypes}
import io.shiftleft.semanticcpg.language.*
import io.shiftleft.semanticcpg.testing.MockCpg
import overflowdb.BatchedUpdate.DiffGraphBuilder

/** Builds the graphs of small programs for tests: files with functions, their annotations and
  * statements, and lets the passes of x2cpg add the control flow and dominators.
  */
object GraphSketch:

  enum Node:
    case Name(name: String, line: Int)
    case Text(code: String, line: Int)
    case Call(
      name: String,
      code: String,
      line: Int,
      arguments: List[Node],
      tags: List[String] = Nil,
      fullName: String = ""
    )
    case Ref(function: String, line: Int)
    case Block(statements: List[Node], line: Int)
    case If(line: Int, condition: Node, body: List[Node])
    case Return(line: Int, values: List[Node] = Nil)

  /** A function. `annotations` are of the function, `typeAnnotations` of its class. A parameter
    * that is taken apart is written as `name|code`.
    */
  final case class Function(
    name: String,
    file: String,
    body: List[Node],
    fullName: String = "",
    parameters: List[String] = Nil,
    annotations: List[String] = Nil,
    className: String = "",
    typeAnnotations: List[String] = Nil,
    line: Int = 1
  )

  import Node.*

  def graph(language: String, functions: Function*): Cpg =
    val files  = functions.map(_.file).distinct
    val sketch = files.foldLeft(MockCpg().withMetaData(language, List("base")))(_.withFile(_))
    val cpg = sketch.withCustom { (diff: DiffGraphBuilder, cpg: Cpg) =>
      val types = scala.collection.mutable.Map.empty[String, NewTypeDecl]
      functions.foreach { f =>
        val full = if f.fullName.isEmpty then f.name else f.fullName
        val method = NewMethod().name(f.name).fullName(full).filename(f.file)
            .lineNumber(f.line).lineNumberEnd(f.line + 20).code(f.name).isExternal(false)
        val body = NewBlock().code("{}").order(f.parameters.size + 1).argumentIndex(1)
        val exit = NewMethodReturn().code("RET").order(f.parameters.size + 2)
        List(method, body, exit).foreach(diff.addNode)
        diff.addEdge(method, body, EdgeTypes.AST)
        diff.addEdge(method, exit, EdgeTypes.AST)
        diff.addEdge(method, cpg.file.name(f.file).head, EdgeTypes.SOURCE_FILE)
        f.parameters.zipWithIndex.foreach { (name, i) =>
          val p = NewMethodParameterIn().name(name.takeWhile(_ != '|'))
              .code(name.drop(name.indexOf('|') + 1)).index(i + 1).order(i + 1).lineNumber(f.line)
          diff.addNode(p)
          diff.addEdge(method, p, EdgeTypes.AST)
        }
        def annotation(code: String, on: NewNode): Unit =
          val name = code.stripPrefix("@").takeWhile(c => c != '(')
          val a    = NewAnnotation().code(code).name(name).fullName(name).lineNumber(f.line)
          diff.addNode(a)
          diff.addEdge(on, a, EdgeTypes.AST)
        f.annotations.foreach(annotation(_, method))
        if f.className.nonEmpty then
          val owner = types.getOrElseUpdate(
            f.className, {
                val t = NewTypeDecl().name(f.className).fullName(f.className).filename(f.file)
                    .lineNumber(1)
                diff.addNode(t)
                f.typeAnnotations.foreach(annotation(_, t))
                t
            }
          )
          diff.addEdge(owner, method, EdgeTypes.AST)

        def add(code: Node, parent: NewNode, order: Int): NewNode =
          val node: NewNode = code match
            case Name(name, line) =>
                NewIdentifier().name(name).code(name).lineNumber(line).order(order)
                    .argumentIndex(order)
            case Text(text, line) =>
                NewLiteral().code(text).lineNumber(line).order(order).argumentIndex(order)
            case Call(name, text, line, _, _, full) =>
                NewCall().name(name).methodFullName(if full.isEmpty then name else full)
                    .code(text).lineNumber(line).order(order).argumentIndex(order)
            case Ref(function, line) =>
                NewMethodRef().methodFullName(function).code(function).lineNumber(line)
                    .order(order).argumentIndex(order)
            case Block(_, line) =>
                NewBlock().code("[]").lineNumber(line).order(order).argumentIndex(order)
            case If(line, _, _) =>
                NewControlStructure().controlStructureType("IF").code("if").lineNumber(line)
                    .order(order).argumentIndex(order)
            case Return(line, _) =>
                NewReturn().code("return").lineNumber(line).order(order).argumentIndex(order)
          diff.addNode(node)
          diff.addEdge(parent, node, EdgeTypes.AST)
          code match
            case Call(_, _, _, arguments, tags, _) =>
                arguments.zipWithIndex.foreach { (a, i) =>
                    diff.addEdge(node, add(a, node, i + 1), EdgeTypes.ARGUMENT)
                }
                tags.foreach { name =>
                  val tag = NewTag().name(name)
                  diff.addNode(tag)
                  diff.addEdge(node, tag, EdgeTypes.TAGGED_BY)
                }
            case Return(_, values) =>
                values.zipWithIndex.foreach((v, i) => add(v, node, i + 1))
            case Block(statements, _) =>
                statements.zipWithIndex.foreach((s, i) => add(s, node, i + 1))
            case If(line, condition, statements) =>
                diff.addEdge(node, add(condition, node, 1), EdgeTypes.CONDITION)
                val inner = NewBlock().code("{}").lineNumber(line).order(2).argumentIndex(2)
                diff.addNode(inner)
                diff.addEdge(node, inner, EdgeTypes.AST)
                statements.zipWithIndex.foreach((s, i) => add(s, inner, i + 1))
            case _ =>
          end match
          node
        end add

        f.body.zipWithIndex.foreach((s, i) => add(s, body, i + 1))
      }
    }.cpg
    new CfgCreationPass(cpg).createAndApply()
    new CfgDominatorPass(cpg).createAndApply()
    new CdgPass(cpg).createAndApply()
    cpg
  end graph
end GraphSketch
