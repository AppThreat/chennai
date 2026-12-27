package io.appthreat.chennai.engine.handlers

import io.shiftleft.codepropertygraph.generated.nodes.*
import io.shiftleft.semanticcpg.language.*

import scala.collection.mutable
import scala.util.Try

/** What the code of a protection does about access: whether it refuses a request, whether it reads
  * who sends it, and which function of a library it is or returns. Each is `None` where the code
  * that would tell is not there to read.
  */
final case class Conduct(
  refuses: Option[Boolean],
  identity: Option[Boolean],
  library: Option[String]
)

final class Conducts(project: AccessProject):
  import project.guards
  import guards.{argument, calleesOf, isAccess, isOperator}

  private val MaxDepth     = 3
  private val MaxFunctions = 40

  private val Refusal = List(
    // `res.status(401)`, `abort(403)`, `HttpResponse(status=401)`.
    ("""\b(status|sendStatus|abort|code|writeHead|HTTPException|sendError|send|Response|""" +
        """HttpResponse|JsonResponse|make_response|jsonify)\s*\([^()]*\b40[13]\b""").r,
    """\bstatus(Code|_code)?\s*[=:]\s*40[13]\b""".r,
    ("""\b(UNAUTHORIZED|FORBIDDEN|SC_UNAUTHORIZED|SC_FORBIDDEN|HTTP_40[13]_\w+|""" +
        """HttpResponseForbidden)\b""").r,
    ("""(?i)\b(throw|raise)\b[^;\n]*(unauthori[sz]ed|forbidden|permissiondenied|accessdenied|""" +
        """notauthenticated|authenticationfailed)""").r,
    """(?i)\bredirect\w*\s*\([^)]*(log_?in|sign_?in|sign-in|/sso\b|/auth\b)""".r,
    """\bredirect_to_login\b""".r
  )

  private val Identity =
      ("""(?i)\b(session\w*|cookies|signedCookies|authorization|\w*token\w*|current_?user|logged_?in_?user|""" +
          """getPrincipal|getUserPrincipal|getAuthentication|getRemoteUser|""" +
          """SecurityContextHolder|authenticatedUsers)\b|\b(req|request)\.(user|auth|""" +
          """principal)\b|\bg\.user\b""").r

  def refuses(code: String): Boolean = Refusal.exists(_.findFirstIn(code).isDefined)

  def identity(code: String): Boolean = Identity.findFirstIn(code).isDefined

  /** The function of the project that a call runs. */
  private def callees(c: Call): List[Method] =
      if isOperator(c) then Nil
      else
        calleesOf(c).filterNot(_.isExternal) match
          case Nil if JsModules(project).isScript(guards.fileOf(c)) =>
              JsModules(project).functionOf(c).toList
          case found => found

  private def full(name: String): Boolean =
      !name.startsWith("<") && name.contains(":") && !name.contains("::")

  /** The full name of what a call runs, when it is no function of the project. */
  def external(e: AstNode): Option[String] = e match
    case c: Call if !isOperator(c) && !isAccess(c) && callees(c).isEmpty =>
        Option(c.methodFullName).filter(full).orElse(c.dynamicTypeHintFullName.find(full))
    case _ => None

  /** The full name under which a file takes a name from a package. */
  def imported(name: String, file: String): Option[String] =
    val parts = name.takeWhile(_ != '(').split('.').toList
    project.callsByFile.getOrElse(file, Nil).iterator
        .filter(a =>
            a.name == "<operator>.assignment" && argument(a, 1).exists(_.code == parts.head)
        )
        .flatMap(argument(_, 2))
        .collect {
            case c: Call if c.name == "import" =>
                c.argument.l.filter(_.argumentIndex > 0).map(a => guards.unquote(a.code))
                    .filter(_.nonEmpty)
            case c: Call if c.name == "require" =>
                argument(c, 1).flatMap(project.literal).toList
        }
        .find(found => found.nonEmpty && !found.head.startsWith(".") && !ofProject(found.head))
        .map(found => (found ++ parts.tail).mkString("."))

  private def ofProject(module: String): Boolean =
    val path = module.replace('.', '/') + ".py"
    project.methodsByFile.keys.exists(f => f == path || f.endsWith("/" + path))

  /** Whether a call is made on something that the function was given, as `res.json(..)` is. */
  private def onParameter(c: Call, method: Method): Boolean =
    val parameters = method.parameter.name.l.toSet
    def root(node: AstNode, depth: Int): Boolean = node match
      case i: Identifier =>
          parameters(i.name) || guards.isTemporary(i.name) && depth < 20 &&
          guards.definitionsFor(i).flatMap(argument(_, 2)).exists(root(_, depth + 1))
      case c: Call if depth < 20 => argument(c, 0).exists(root(_, depth + 1))
      case _                     => false
    parameters(c.name) || root(c, 0)

  /** What a function returns from a library, also through functions of the project. */
  private def returned(method: Method, depth: Int): Option[String] =
      method.ast.isReturn.l.filter(r => Try(r.method).toOption.contains(method))
          .flatMap(_.astChildren.l).iterator.flatMap {
              case c: Call if !isOperator(c) && !onParameter(c, method) =>
                  external(c).orElse(
                    if depth >= MaxDepth then None
                    else callees(c).iterator.flatMap(returned(_, depth + 1)).nextOption()
                  )
              case _ => None
          }.nextOption()

  /** The function, what is written in it and what it calls. */
  private def reached(method: Method): List[Method] =
    val seen  = mutable.LinkedHashSet.empty[Method]
    var queue = List(method -> 0)
    while queue.nonEmpty && seen.size < MaxFunctions do
      val (m, depth) = queue.head
      queue = queue.tail
      if seen.add(m) then
        val inner = m.ast.isMethodRef.l
            .flatMap(r => project.methodByFullName.get(r.methodFullName)).map(_ -> depth)
        val called =
            if depth >= MaxDepth then Nil
            else m.ast.isCall.l.flatMap(callees).map(_ -> (depth + 1))
        queue = queue ++ inner ++ called
    seen.toList

  private val cache = mutable.Map.empty[Method, Conduct]

  def of(method: Method): Conduct = cache.getOrElseUpdate(
    method, {
        val functions = reached(method)
        val calls = functions.flatMap(_.ast.l).collect {
            case c: Call    => c.code
            case r: Return  => r.code
            case u: Unknown => u.code
        }
        val library = returned(method, 0)
        // A function of a library may do either, and its code is not here.
        def told(found: Boolean) = Option.when(found || library.isEmpty)(found)
        Conduct(
          told(calls.exists(refuses)),
          told(
            calls.exists(identity) ||
                functions.flatMap(_.parameter.l).exists(p =>
                    p.typeFullName.matches(".*\\b(Principal|Authentication|UserDetails)$")
                )
          ),
          library
        )
    }
  )
end Conducts
