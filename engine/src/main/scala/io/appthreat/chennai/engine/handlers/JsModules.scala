package io.appthreat.chennai.engine.handlers

import io.shiftleft.codepropertygraph.generated.nodes.*
import io.shiftleft.semanticcpg.language.*

import scala.util.Try

/** How a JavaScript or TypeScript project names its functions across files: what `require` and
  * `import` bring in, what a file exports, and what a factory returns.
  */
final class JsModules(project: AccessProject):
  import project.guards
  import guards.{argument, fileOf, isAccess, isOperator, lineOf}

  private val Extensions =
      List("", ".js", ".ts", ".mjs", ".cjs", ".jsx", ".tsx", "/index.js", "/index.ts")

  def isScript(file: String): Boolean =
      file.matches(".*\\.[cm]?[jt]sx?") && !file.contains("node_modules/")

  private def calls(file: String): List[Call] = project.callsByFile.getOrElse(file, Nil)

  private def assignments(file: String): List[Call] =
      calls(file).filter(_.name == "<operator>.assignment")

  /** What a name of a file is given. */
  def assigned(name: String, file: String): List[Expression] =
      assignments(file).filter(a => argument(a, 1).exists(_.code == name)).flatMap(argument(_, 2))

  private def required(e: AstNode): Option[String] = e match
    case c: Call if c.name == "require" || c.name == "import" =>
        argument(c, 1).flatMap(project.literal)
    case _ => None

  /** The file that `spec`, such as `./lib/security`, names when a file of the project says it. */
  def module(from: String, spec: String): Option[String] =
      if !spec.startsWith(".") then None
      else
        val folder = from.split('/').dropRight(1).toList
        val path = spec.split('/').foldLeft(folder) {
            case (at, "." | "")            => at
            case (at, "..") if at.nonEmpty => at.init
            case (at, part)                => at :+ part
        }.mkString("/")
        Extensions.map(path + _).find(project.methodsByFile.contains)

  /** The module that a name of a file stands for, and the member of it that it is. */
  def imported(name: String, file: String): Option[(String, Option[String])] =
      assigned(name, file).iterator.flatMap {
          case c: Call if isAccess(c) =>
              argument(c, 1).flatMap(required).flatMap(module(file, _))
                  .map(_ -> argument(c, 2).map(_.code))
          case other => required(other).flatMap(module(file, _)).map(_ -> None)
      }.nextOption()

  private def referred(e: AstNode): Option[Method] = e match
    case r: MethodRef => project.methodByFullName.get(r.methodFullName)
    case _            => None

  /** The function that a file gives out under a name, or as a whole. */
  def exported(file: String, member: Option[String], depth: Int = 0): Option[Method] =
    val names = member.fold(List("module.exports", "exports.default"))(m =>
        List(s"exports.$m", s"module.exports.$m")
    )
    val byExport = names.iterator.flatMap(assigned(_, file))
        .flatMap(e => resolve(e, file, depth + 1)).nextOption()
    byExport.orElse(member.flatMap { m =>
      val own = project.methodsByFile.getOrElse(file, Nil).filter(_.name == m)
      own.find(_.fullName == s"$file::program:$m").orElse(own.headOption)
    })

  /** The function that an expression stands for: a function, a name of one, a member of a module or
    * what a factory returns.
    */
  def resolve(e: AstNode, file: String, depth: Int = 0): Option[Method] =
      if depth > 6 then None
      else
        e match
          case r: MethodRef => referred(r)
          case i: Identifier =>
              project.methodsByFile.getOrElse(file, Nil)
                  .find(_.fullName == s"$file::program:${i.name}")
                  .orElse(imported(i.name, file).flatMap((m, member) =>
                      exported(m, member, depth + 1)
                  ))
                  .orElse(assigned(i.name, file).iterator
                      .flatMap(resolve(_, file, depth + 1)).nextOption())
          case c: Call if isAccess(c) =>
              for
                owner  <- argument(c, 1).collect { case i: Identifier => i.name }
                member <- argument(c, 2).map(_.code)
                (m, _) <- imported(owner, file)
                found  <- exported(m, Some(member), depth + 1)
              yield found
          case c: Call if !isOperator(c) => made(c, file, depth + 1)
          case _                         => None

  /** The function that is called, when it is one of the project. */
  def functionOf(c: Call): Option[Method] =
    val file = fileOf(c)
    argument(c, 0) match
      case Some(i: Identifier) if i.name != "this" =>
          imported(i.name, file).flatMap((m, _) => exported(m, Some(c.name)))
      case _ =>
          project.methodsByFile.getOrElse(file, Nil)
              .find(_.fullName == s"$file::program:${c.name}")
              .orElse(imported(c.name, file).flatMap((m, member) => exported(m, member)))

  /** What a function returns, when it is a function of the project. */
  private def returned(method: Method, depth: Int): Option[Method] =
      method.ast.isReturn.l.filter(r => Try(r.method).toOption.contains(method))
          .flatMap(_.astChildren.l).iterator
          .flatMap(resolve(_, method.filename, depth + 1)).nextOption()

  /** The function that a call such as `security.isAuthorized()` gives: the one that the factory
    * returns. A call that only wraps a function, such as `asyncHandler(login())`, gives that one.
    */
  def made(c: Call, file: String, depth: Int = 0): Option[Method] =
    def wrapped = c.argument.l.filter(_.argumentIndex > 0) match
      case List(only) => only match
            case _: MethodRef | _: Identifier => resolve(only, file, depth + 1)
            case inner: Call                  => resolve(inner, file, depth + 1)
            case _                            => None
      case _ => None
    val factory = functionOf(c)
    if factory.exists(runsItsArgument(_, depth)) then wrapped
    else factory.flatMap(returned(_, depth)).orElse(wrapped)

  /** Whether a function returns one that calls what the function was given: `fn => (req, res, next)
    * \=> fn(req, res, next).catch(next)`.
    */
  private def runsItsArgument(method: Method, depth: Int): Boolean =
      method.parameter.l.filter(_.name != "this") match
        case List(only) =>
            returned(method, depth).exists(_.ast.isCall.nameExact(only.name).nonEmpty)
        case _ => false
end JsModules
