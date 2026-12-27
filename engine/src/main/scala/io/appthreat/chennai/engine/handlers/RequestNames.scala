package io.appthreat.chennai.engine.handlers

import io.shiftleft.codepropertygraph.generated.nodes.*
import io.shiftleft.semanticcpg.language.*

import scala.collection.mutable

/** The names by which a function has parts of the request after taking its parameter apart, as `({
  * params, body }: Request, res) => params.id` does. Code that decides what is read from the
  * request sees them written as `req.params.id`.
  */
final class RequestNames(project: AccessProject):
  import project.guards
  import guards.{argument, isAccess, parent}

  private val Parts = Set(
    "body",
    "params",
    "query",
    "headers",
    "cookies",
    "signedCookies",
    "files",
    "file",
    "user",
    "session",
    "auth"
  )

  private val Request = """(?s)^\{.*\}\s*:\s*[\w.]*Request\b.*""".r

  private val cache = mutable.Map.empty[Method, List[(scala.util.matching.Regex, String)]]

  /** Whether a parameter that is taken apart holds the request. */
  private def isRequest(p: MethodParameterIn, method: Method): Boolean =
      p.code.startsWith("{") && (Request.matches(p.code) ||
          p.index == 1 && method.parameter.name.l.exists(Set("res", "response")))

  private def outer(method: Method): Option[Method] =
      Iterator.iterate(parent(method))(_.flatMap(parent)).takeWhile(_.isDefined).take(100)
          .flatten.collectFirst { case m: Method => m }

  private def own(method: Method): List[(String, String)] =
    val requests = method.parameter.l.filter(isRequest(_, method)).map(_.name).toSet
    if requests.isEmpty then Nil
    else
      val names = mutable.LinkedHashMap.from(requests.map(_ -> "req"))
      // `{ params: { id } }` takes apart what was taken apart.
      guards.definitionsOf(method).foreach { (name, assignment) =>
          argument(assignment, 2).foreach {
              case c: Call if isAccess(c) =>
                  argument(c, 1).zip(argument(c, 2)).foreach {
                      case (from: Identifier, field) =>
                          names.get(from.name).foreach { whole =>
                              if whole != "req" || Parts(field.code) then
                                names(name) = s"$whole.${field.code}"
                          }
                      case _ =>
                  }
              case _ =>
          }
      }
      names.toList
    end if
  end own

  private def rewrites(method: Method): List[(scala.util.matching.Regex, String)] =
      cache.getOrElseUpdate(
        method,
        own(method).map((name, whole) =>
            (s"(?<![\\w.$$])${java.util.regex.Pattern.quote(name)}(?![\\w$$])".r, whole)
        ) ++ outer(method).toList.flatMap(rewrites)
      )

  def spelled(code: String, method: Method): String =
      rewrites(method).foldLeft(code) { case (text, (name, whole)) =>
          name.replaceAllIn(text, whole)
      }

  /** The code of a node on one line, with what is read from the request written out. */
  def of(node: AstNode): String =
    val code = SourceText.readable(node.code)
    node match
      case c: CfgNode => guards.methodOf(c).fold(code)(spelled(code, _))
      case _          => code
end RequestNames
