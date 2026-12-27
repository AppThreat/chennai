package io.appthreat.chennai.engine.handlers

import io.circe.Json
import io.shiftleft.codepropertygraph.Cpg
import io.shiftleft.codepropertygraph.generated.nodes.*
import io.shiftleft.semanticcpg.language.*

import scala.collection.mutable
import scala.util.Try

/** `access`: each route of a web application with what stands before its handler and what the
  * handler does to data.
  *
  * No decorator or middleware is judged by its name: every one is listed with its code, so that the
  * reader can tell what it protects. What cannot be resolved is listed under `unknown`.
  */
object AccessHandler:

  private val MaxRoutes      = 1000
  private val MaxProtections = 60
  private val MaxUnknown     = 100

  def command(cpg: Cpg, sourceRoot: Option[String], atomPath: Option[String]): Json =
    val project = AccessProject(cpg, Guards(cpg), SourceText(cpg, sourceRoot, atomPath))
    val routes = List(PythonRoutes(project), JavaRoutes(project), JsRoutes(project))
        .flatMap(finder =>
            Try(finder.routes).recover { case e =>
                project.cannot(s"routes could not be read: ${e.toString.take(200)}")
                Nil
            }.get
        )
        .distinct
        .sortBy(r => (r.file, r.line, r.method.getOrElse(""), r.path.getOrElse("")))
    if routes.isEmpty then
      project.cannot(
        "no route was recognised in this atom; this says nothing about how the application is " +
            "protected"
      )
    if routes.sizeIs > MaxRoutes then
      project.cannot(s"only the first $MaxRoutes of ${routes.size} routes are listed")
    val shown = routes.take(MaxRoutes)
    // What stands before every route is given once.
    val everywhere = shown match
      case Nil => Nil
      case first :: rest =>
          first.protections.filter(p => p.wide && rest.forall(_.protections.contains(p)))
    val operations = Operations(project)
    val json = shown.map { route =>
      val protections = (route.protections.filterNot(everywhere.contains) ++
          route.functions.flatMap(operations.bodyChecks)).distinct
      if protections.sizeIs > MaxProtections then
        project.cannot(
          s"only $MaxProtections protections are listed for ${route.file}:${route.line}"
        )
      Json.obj(
        "method"  -> route.method.fold(Json.Null)(Json.fromString),
        "path"    -> route.path.fold(Json.Null)(Json.fromString),
        "handler" -> Json.fromString(route.handler),
        "handler_files" -> Json.arr(
          route.functions.map(_.filename).distinct.sorted.map(Json.fromString)*
        ),
        "file"                  -> Json.fromString(route.file),
        "line"                  -> Json.fromInt(route.line),
        "protections"           -> Json.arr(protections.take(MaxProtections).map(project.json)*),
        "operations"            -> Json.arr(operations.of(route)*),
        "handler_is_protection" -> Json.fromBoolean(route.handlerIsProtection)
      )
    }
    val unknown = project.unknown.toList
    val listed =
        if unknown.sizeIs <= MaxUnknown then unknown
        else unknown.take(MaxUnknown) :+ s"${unknown.size - MaxUnknown} more are not listed"
    Json.obj(
      "routes"  -> Json.arr(json*),
      "global"  -> Json.arr(everywhere.distinct.map(project.json)*),
      "unknown" -> Json.arr(listed.map(Json.fromString)*),
      "total"   -> Json.fromInt(routes.size)
    )
  end command
end AccessHandler

/** Something that stands before a handler. `wide` says that it was set for the whole application.
  */
final case class Protection(
  name: String,
  how: String,
  code: String,
  file: String,
  line: Int,
  definition: Option[Method],
  wide: Boolean = false,
  /** The parts of a request that are read, where there is no function to read them from. */
  reads: List[String] = Nil,
  /** What it does about access, where there is no function to read that from. */
  conduct: Conduct = Conduct(None, None, None)
)

/** A route. `functions` are the functions that handle it. */
final case class Route(
  method: Option[String],
  path: Option[String],
  handler: String,
  functions: List[Method],
  file: String,
  line: Int,
  protections: List[Protection],
  /** Whether what is given as the handler hands the request on, as a protection does. */
  handlerIsProtection: Boolean = false
)

trait RouteFinder:
  def routes: List[Route]

/** What the finders of routes share about one graph. */
final class AccessProject(val cpg: Cpg, val guards: Guards, val source: SourceText):

  val unknown: mutable.LinkedHashSet[String] = mutable.LinkedHashSet.empty

  def cannot(what: String): Unit = unknown += what

  lazy val methods: List[Method] = cpg.method.isExternal(false).l

  lazy val methodsByName: Map[String, List[Method]] = methods.groupBy(_.name)

  lazy val methodsByFile: Map[String, List[Method]] = methods.groupBy(_.filename)

  lazy val methodByFullName: Map[String, Method] = methods.map(m => m.fullName -> m).toMap

  lazy val callsByFile: Map[String, List[Call]] =
      cpg.call.l.groupBy(guards.fileOf).map((file, calls) =>
          file -> calls.sortBy(c => (guards.lineOf(c), c.columnNumber.map(_.toInt).getOrElse(0)))
      )

  def code(node: AstNode): String = node match
    case c: Call => guards.shownCode(c)
    case n       => SourceText.line(n.code)

  def literal(e: AstNode): Option[String] = e match
    case l: Literal if l.code.matches("(?s)^[rbu]{0,2}[\"'`].*") => Some(guards.unquote(l.code))
    case _                                                       => None

  /** The parts of a request that the code of a function reads, also in the functions written in it.
    */
  def reads(method: Method): List[String] =
    val seen = mutable.Set.empty[Method]
    def in(m: Method, depth: Int): List[AstNode] =
        if depth > 2 || !seen.add(m) then Nil
        else
          val own = m.ast.l
          own ++ own.collect { case r: MethodRef => r }
              .flatMap(r => methodByFullName.get(r.methodFullName)).flatMap(in(_, depth + 1))
    readsOf(in(method, 0))

  def readsOf(nodes: List[AstNode]): List[String] =
    // What is assigned to is not read.
    val written = nodes.collect {
        case c: Call if c.name == "<operator>.assignment" => guards.argument(c, 1)
    }.flatten.flatMap(_.ast.l).toSet[AstNode]
    val found = nodes.filterNot(written).collect {
        case c: Call if guards.isAccess(c) && DataNames.request(names.of(c)) => names.of(c)
        // Python's `session` is a name of its own, also without a key.
        case i: Identifier if i.name == "session" && guards.fileOf(i).endsWith(".py") => i.name
    }.distinct
    // The longest text of each read, such as `req.body.role` and not `req.body` as well.
    found.filterNot(r =>
        found.exists(o => o != r && (o.startsWith(r + ".") || o.startsWith(r + "[")))
    )
        .take(20)

  lazy val conducts: Conducts = Conducts(this)

  lazy val names: RequestNames = RequestNames(this)

  private def conduct(p: Protection): Conduct =
      p.definition.fold(
        if p.how == "body" then p.conduct
        else p.conduct.copy(library = p.conduct.library.orElse(conducts.imported(p.name, p.file)))
      )(conducts.of)

  def json(p: Protection): Json =
    val does = conduct(p)
    Json.obj(
      "refuses"  -> does.refuses.fold(Json.Null)(Json.fromBoolean),
      "identity" -> does.identity.fold(Json.Null)(Json.fromBoolean),
      "library"  -> does.library.fold(Json.Null)(Json.fromString),
      "name"     -> Json.fromString(p.name),
      "how"      -> Json.fromString(p.how),
      "code"     -> Json.fromString(p.code),
      "file"     -> Json.fromString(p.file),
      "line"     -> Json.fromInt(p.line),
      "reads" -> Json.arr(
        (p.reads ++ p.definition.toList.flatMap(reads)).distinct.map(Json.fromString)*
      ),
      "definition" -> source.definition(p.definition)
    )

  /** The only function of the project with this name, preferring one in `file`. */
  def function(name: String, file: String): Option[Method] =
    val all = methodsByName.getOrElse(name, Nil)
    all.filter(_.filename == file) match
      case List(one) => Some(one)
      case _         => Option.when(all.sizeIs == 1)(all.head)

  def protection(
    name: String,
    how: String,
    at: AstNode,
    definition: Option[Method],
    wide: Boolean = false
  ): Protection =
      Protection(
        name,
        how,
        code(at),
        guards.fileOf(at),
        guards.lineOf(at),
        definition,
        wide,
        conduct = Conduct(None, None, conducts.external(at))
      )
end AccessProject

/** The names by which data of a request and of the signed-in user are read. */
object DataNames:

  private val Input =
      ("""\b(req|request)\.(body|params|query|headers|cookies|files|file|args|form|json|values|""" +
          """data|GET|POST|FILES|META|path_params|query_params|get_json|getParameter|getHeader)\b""").r

  private val Principal =
      ("""\b(req|request)\.(session|user|auth|principal)\b|(?<![\w.])session\s*(\[|\.get\(|\.uid|""" +
          """\.user)|\bg\.user\b|\bcurrent_?[Uu]ser\b|\bres\.locals\b|\bctx\.state\.user\b|""" +
          """\bauthenticatedUsers\.|\bSecurityContextHolder\b|\bgetUserPrincipal\b""").r

  def input(code: String): Boolean = Input.findFirstIn(code).isDefined

  def principal(code: String): Boolean = Principal.findFirstIn(code).isDefined

  def request(code: String): Boolean = input(code) || principal(code)
