package io.appthreat.chennai.engine.handlers

import io.shiftleft.codepropertygraph.generated.nodes.*
import io.shiftleft.semanticcpg.language.*

import scala.collection.mutable

/** The routes of Express: `app.get(path, middleware.., handler)`, `app.route(path).get(..)`, and
  * what `use` puts before the routes that are registered after it.
  */
final class JsRoutes(project: AccessProject) extends RouteFinder:
  import project.{cannot, code, guards}
  import guards.{argument, fileOf, lineOf}

  private val modules = JsModules(project)

  private val Verbs =
      Set("get", "post", "put", "delete", "del", "patch", "head", "options", "all")
  private val Usual = "(?i)^(app|api|server|router)$|^\\w*(Router|App)$".r

  private def calls = project.callsByFile.toList.filter(c => modules.isScript(c._1)).sortBy(_._1)
      .flatMap(_._2)

  /** A name of a file that an application or a router is bound to. */
  private case class Receiver(file: String, name: String)

  /** A function given to a registration, as it is written. */
  private case class Given(node: Expression, method: Option[Method], factory: Option[Method]):
    def text: String = code(node)

    /** The name of what is written: `security.isAuthorized()`, `requireLogin`. */
    def name: String = node match
      case _: MethodRef => method.fold("function")(_.name)
      case _            => SourceText.line(node.code, 80)

  private case class Registration(
    call: Call,
    receiver: Receiver,
    verb: String,
    path: Option[List[String]],
    functions: List[Given],
    /** Where it is registered, for the order within a file. */
    line: Int,
    column: Int
  ):
    def before(other: Registration): Boolean =
        receiver.file == other.receiver.file &&
            (line < other.line || line == other.line && column < other.column)

  private lazy val created: Set[Receiver] =
      calls.filter(_.name == "<operator>.assignment").flatMap { a =>
          for
            name <- argument(a, 1).collect { case i: Identifier => i.name }
            made <- argument(a, 2).collect { case c: Call => c.code }
            if made.matches("(?s)^(new\\s+)?(express(\\.Router)?|Router)\\(.*")
          yield Receiver(fileOf(a), name)
      }.toSet

  private lazy val usesExpress: Boolean =
      calls.exists(c => c.name == "require" && c.code.matches(".*['\"]express['\"].*"))

  private def isRouter(r: Receiver): Boolean =
      created(r) || usesExpress && Usual.findFirstIn(r.name).isDefined

  /** The receiver of a registration, and the path of the `route(path)` that it is chained on. */
  private def receiver(c: Call, depth: Int): Option[(Receiver, Option[Expression])] =
      argument(c, 0) match
        case Some(i: Identifier) if guards.isTemporary(i.name) && depth < 20 =>
            guards.methodOf(c).toList.flatMap(guards.definitionsOf).collectFirst {
                case (name, a) if name == i.name => argument(a, 2)
            }.flatten.collect { case made: Call => made }.flatMap { made =>
                if made.name == "route" then
                  argument(made, 0).collect { case r: Identifier =>
                      Receiver(fileOf(made), r.name) -> argument(made, 1)
                  }
                else if Verbs(made.name) then receiver(made, depth + 1)
                else None
            }
        case Some(i: Identifier) => Some(Receiver(fileOf(c), i.name) -> None)
        case _                   => None

  /** The elements of an array that is written out. */
  private def elements(e: Expression): Option[List[Expression]] = e match
    case b: Block if b.ast.isCall.name("__ecma\\.Array\\.factory").nonEmpty =>
        Some(b.astChildren.l.collect {
            case c: Call if c.code.contains(".push(") => argument(c, 1)
        }.flatten)
    case _ => None

  /** The paths that an argument gives, or `None` when it is no path. */
  private def paths(e: Expression): Option[List[String]] = e match
    case l: Literal =>
        project.literal(l).filter(p => p.startsWith("/") || p == "*").map(List(_))
            .orElse(Option.when(l.code.startsWith("/") && l.code.length > 2)(List(l.code)))
    case other =>
        elements(other).flatMap { all =>
          val found = all.flatMap(paths(_).getOrElse(Nil))
          Option.when(found.nonEmpty && found.sizeIs == all.size)(found)
        }

  private def isPathLike(e: Expression): Boolean =
      paths(e).isDefined || (e match
        case c: Call => c.name == "<operator>.formatString" ||
            c.name == "<operator>.addition"
        case _ => false
      )

  /** The arguments as they are written. The frontend adds a reference to each function that is
    * named after them, with a gap in the numbering.
    */
  private def arguments(c: Call): (List[Expression], Map[String, Method]) =
    val all     = c.argument.l.filter(_.argumentIndex > 0).sortBy(_.argumentIndex)
    val written = all.zipWithIndex.takeWhile((a, i) => a.argumentIndex == i + 1).map(_._1)
    val named = all.drop(written.size).collect { case r: MethodRef => r }.flatMap(r =>
        project.methodByFullName.get(r.methodFullName).map(r.code.split("[:.]").last -> _)
    ).toMap
    (written, named)

  private def function(
    e: Expression,
    named: Map[String, Method],
    file: String,
    depth: Int = 0
  ): List[Given] =
      elements(e) match
        case Some(all) if depth < 3 => all.flatMap(function(_, named, file, depth + 1))
        case _ =>
            e match
              case c: Call if !guards.isAccess(c) && !guards.isOperator(c) =>
                  List(Given(c, modules.made(c, file), modules.functionOf(c)))
              case i: Identifier =>
                  val own = modules.resolve(i, file).orElse(named.get(i.name))
                  List(Given(i, own, None))
              case other => List(Given(other, modules.resolve(other, file), None))

  private def registration(c: Call): Option[Registration] =
      receiver(c, 0).filter((r, _) => isRouter(r)).flatMap { (r, routePath) =>
        val (written, named) = arguments(c)
        val verb             = if c.name == "del" then "delete" else c.name
        val first            = written.headOption
        val (path, rest) = routePath match
          case Some(p)                          => (Some(paths(p)), written)
          case None if first.exists(isPathLike) => (Some(paths(first.get)), written.tail)
          case None if verb == "use"            => (None, written)
          // `app.get("env")` reads a setting.
          case None if written.sizeIs < 2 => (Some(None), Nil)
          case None                       => (Some(None), written.tail)
        // A registration is on the line of its first function, also in a chain.
        val at        = written.lastOption.filter(_ => routePath.isDefined).getOrElse(c)
        val functions = rest.flatMap(function(_, named, fileOf(c)))
        Option.when(functions.nonEmpty)(Registration(
          c,
          r,
          verb,
          path.flatten,
          functions,
          if lineOf(at) > 0 then lineOf(at) else lineOf(c),
          at.columnNumber.map(_.toInt).getOrElse(0)
        )).filter(x => verb == "use" || path.isDefined).map { x =>
          if x.path.isEmpty && path.isDefined then
            cannot(s"the path of the route at ${fileOf(c)}:${x.line} is not a fixed text")
          x
        }
      }

  /** Whether a function hands the request on: it calls its third parameter without an error. */
  private def passesOn(method: Method): Boolean =
      method.parameter.l.filter(_.name != "this").sortBy(_.index).lift(2).exists { next =>
          method.ast.isCall.nameExact(next.name)
              .exists(c => c.argument.l.forall(_.argumentIndex == 0))
      }

  /** Whether what is given stands before a handler rather than answers: it hands the request on, or
    * a factory of the project makes it with a library.
    */
  private def guardsOthers(g: Given): Boolean =
      g.method.exists(passesOn) || g.method.isEmpty && g.factory.isDefined

  private def protection(g: Given, how: String, wide: Boolean): Protection =
      Protection(
        g.name,
        how,
        g.text,
        fileOf(g.node),
        lineOf(g.node),
        g.factory.orElse(g.method),
        wide,
        conduct = Conduct(None, None, project.conducts.external(g.node))
      )

  private def segments(path: String): List[String] =
      path.toLowerCase.split('/').filter(_.nonEmpty).toList

  /** Whether `use(prefix)` covers a route of this path. */
  private def covers(prefix: String, path: String): Boolean =
    val (p, r) = (segments(prefix), segments(path))
    p.sizeIs <= r.size && p.zip(r).forall((a, b) => a == "*" || a.startsWith(":") || a == b)

  private def join(prefix: String, path: String): String =
      "/" + List(prefix, path).map(_.stripPrefix("/").stripSuffix("/")).filter(_.nonEmpty)
          .mkString("/")

  /** The receivers that `use` gives a path to: a router of the same file, or of a module. */
  private def mounted(use: Registration, all: List[Registration]): List[(Given, Receiver)] =
      use.functions.flatMap { g =>
          g.node match
            case i: Identifier =>
                val local = Receiver(use.receiver.file, i.name)
                if created(local) && local != use.receiver then List(g -> local)
                else
                  modules.imported(i.name, use.receiver.file).toList.flatMap { (file, _) =>
                      all.map(_.receiver).distinct.filter(r => r.file == file && created(r))
                          .map(g -> _)
                  }
            case c: Call if c.name == "require" =>
                argument(c, 1).flatMap(project.literal)
                    .flatMap(modules.module(use.receiver.file, _)).toList.flatMap { file =>
                        all.map(_.receiver).distinct.filter(r => r.file == file && created(r))
                            .map(g -> _)
                    }
            case _ => Nil
      }

  /** The fields of an object literal that is written out, with their values. */
  private def fields(e: AstNode): List[(String, Expression)] =
      e.ast.isCall.name("<operator>.assignment").l.flatMap { a =>
          argument(a, 1).collect { case c: Call if guards.isAccess(c) => argument(c, 2) }.flatten
              .map(_.code).zip(argument(a, 2))
      }

  /** The texts that a name has in the turns of a loop over a list that is written out: what each
    * object of the list has in the field of that name.
    */
  private def turns(name: String, at: Call): List[String] =
      guards.methodOf(at).toList.flatMap { method =>
        val lists = method.ast.isCall.name("<operator>.iterator").l.flatMap(argument(_, 1))
            .collect { case i: Identifier => i.name }
        guards.definitionsOf(method).filter(d => lists.contains(d._1))
            .flatMap(d => argument(d._2, 2)).flatMap(fields)
            .collect { case (`name`, value) => project.literal(value) }.flatten
      }.distinct

  /** The paths on which `finale.resource` creates a record from the body of a request: the first of
    * its endpoints.
    */
  private def creates(c: Call): List[String] =
    val options = argument(c, 1).toList.flatMap(fields)
    val without = options.exists(o => o._1 == "actions") && !c.code.contains("create")
    val first = options.collectFirst { case ("endpoints", list) => elements(list) }.flatten
        .flatMap(_.headOption)
    if without || !c.code.startsWith("finale.") then Nil
    else
      first.toList.flatMap {
          case t: Call if t.name == "<operator>.formatString" =>
              t.argument.l.sortBy(_.argumentIndex).foldLeft(List("")) { (texts, part) =>
                val values = part match
                  case i: Identifier => turns(i.name, c)
                  case other         => project.literal(other).toList
                for text <- texts; value <- values yield text + value
              }
          case other => project.literal(other).toList
      }

  def routes: List[Route] =
    val all = calls.filter(c => Verbs(c.name) || c.name == "use").flatMap(registration)
    calls.filter(c =>
        c.code.matches("(?s)^finale\\.resource\\(.*") ||
            c.code.matches("(?s)^\\w*(fastify|server)\\.register\\(.*")
    )
        .foreach { c =>
          val stored = creates(c)
          val also =
              if stored.isEmpty then ""
              else
                stored.map("POST " + _).mkString(
                  "; it stores the body of a request as a new record on ",
                  ", ",
                  ""
                )
          cannot(
            s"the routes that ${c.code.takeWhile(_ != '(')} makes at ${fileOf(c)}:${lineOf(c)} " +
                "are not listed" + also
          )
        }
    val uses  = all.filter(_.verb == "use")
    val verbs = all.filter(_.verb != "use")
    val mounts: List[(Registration, Given, Receiver)] =
        uses.flatMap(u => mounted(u, all).map((g, r) => (u, g, r)))
    val routers = mounts.map(_._3).toSet

    /** What `use` of a receiver puts before a registration of it, at a path. */
    def before(
      r: Registration,
      path: Option[String]
    ): List[Protection] =
        uses.filter(u => u.receiver == r.receiver && u.before(r)).flatMap { u =>
          val prefix = u.path
          val applies = prefix match
            case None => true
            case Some(prefixes) =>
                if path.isEmpty then
                  cannot(
                    s"whether use at ${u.receiver.file}:${u.line} covers the route at " +
                        s"${r.receiver.file}:${r.line} cannot be told"
                  )
                if prefixes.exists(_.exists("()?+[".contains(_))) then
                  cannot(
                    s"the pattern of use at ${u.receiver.file}:${u.line} was not applied"
                  )
                path.exists(p => prefixes.exists(covers(_, p)))
          val wide = prefix.forall(_.forall(p => segments(p).isEmpty))
          // What a router is mounted with is not a protection of other routes.
          val mountedHere = mounts.filter(_._1 == u).map(_._2)
          if !applies then Nil
          else
            u.functions.filterNot(mountedHere.contains).map(protection(
              _,
              if wide then "middleware" else "prefix",
              wide && !routers(r.receiver)
            ))
        }

    /** The paths of a receiver: where it is mounted, with what stands before it there. */
    def mountedAt(
      receiver: Receiver,
      path: Option[String],
      depth: Int
    ): List[(Option[String], List[Protection])] =
      val at = mounts.filter(_._3 == receiver)
      if at.isEmpty || depth > 3 then List(path -> Nil)
      else
        at.flatMap { (use, _, _) =>
            use.path.getOrElse(List("")).flatMap { prefix =>
              val full  = path.map(join(prefix, _))
              val outer = mountedAt(use.receiver, full, depth + 1)
              outer.map((whole, more) => whole -> (more ++ before(use, whole.orElse(full))))
            }
        }

    // Registrations of one path run one after the other.
    val byPath = verbs.flatMap(r =>
        r.path.getOrElse(List("")).map(p => (r, Option.when(r.path.isDefined)(p)))
    )
    def samePath(a: (Registration, Option[String]), b: (Registration, Option[String])) =
        a._1.receiver == b._1.receiver && a._2.isDefined && b._2.isDefined &&
            a._2.map(segments) == b._2.map(segments) &&
            (a._1.verb == b._1.verb || a._1.verb == "all")

    val passing = byPath.filter(x => x._1.functions.forall(guardsOthers))
    val superseded = passing.filter(x =>
        byPath.exists(y => y != x && x._1.before(y._1) && samePath(x, y) && x._1.verb != "all")
    ).toSet

    val unresolved = mutable.LinkedHashSet.empty[(String, Int, String)]
    val registered = byPath.filterNot(superseded).flatMap { case entry @ (r, path) =>
        val handler = r.functions.last
        val earlier = passing.filter(x => x != entry && x._1.before(r) && samePath(x, entry))
            .flatMap(_._1.functions)
        val own = r.functions.init ++ Option.when(guardsOthers(handler))(handler)
        if handler.method.isEmpty && handler.factory.isEmpty then
          unresolved += ((fileOf(r.call), r.line, handler.text.take(120)))
        mountedAt(r.receiver, path, 0).map { (full, outer) =>
            Route(
              Option.when(r.verb != "all")(r.verb.toUpperCase),
              full,
              handler.name,
              handler.method.orElse(handler.factory).toList,
              fileOf(r.call),
              r.line,
              outer ++ before(r, path) ++
                  (earlier ++ own).map(protection(_, "middleware", false)),
              guardsOthers(handler)
            )
        }
    }

    // One entry for a file where many are not resolved, such as a copy of it in another folder.
    unresolved.groupBy(_._1).toList.sortBy(_._1).foreach { (file, found) =>
        if found.size > 5 then
          val (_, line, text) = found.minBy(_._2)
          cannot(
            s"${found.size} handlers in $file are not resolved, the first at line $line: $text"
          )
        else
          found.foreach((_, line, text) =>
              cannot(s"the handler at $file:$line is not resolved: $text")
          )
    }

    // `use` of a function that answers is a route of its own.
    val answering = uses.filter(_.path.isDefined).flatMap { u =>
      val handler = u.functions.last
      if mounts.exists(_._1 == u) || !handler.method.exists(m => !passesOn(m)) then Nil
      else
        u.path.get.map(p =>
            Route(
              None,
              Some(p),
              handler.name,
              handler.method.toList,
              fileOf(u.call),
              u.line,
              before(u, Some(p)) ++ u.functions.init.map(protection(_, "middleware", false))
            )
        )
    }

    val apart = verbs.map(_.receiver.file).distinct.filterNot(f =>
        uses.exists(_.receiver.file == f) || mounts.exists(_._3.file == f)
    )
    val elsewhere = uses.map(_.receiver.file).distinct
    if apart.nonEmpty && elsewhere.nonEmpty then
      apart.foreach(f =>
          cannot(
            s"whether middleware of ${elsewhere.mkString(", ")} covers the routes of $f cannot " +
                "be told: the order across files is not known"
          )
      )
    registered ++ answering
  end routes
end JsRoutes
