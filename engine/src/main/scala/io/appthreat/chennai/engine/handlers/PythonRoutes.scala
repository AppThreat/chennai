package io.appthreat.chennai.engine.handlers

import io.shiftleft.codepropertygraph.generated.nodes.*
import io.shiftleft.semanticcpg.language.*

/** The routes of Flask, FastAPI and Django. */
final class PythonRoutes(project: AccessProject) extends RouteFinder:
  import project.{cannot, code, guards, literal}
  import guards.{argument, fileOf, lineOf}

  private val Decorator = """(?s)^@([\w.]+)\s*(?:\((.*)\))?$""".r
  private val Verbs =
      Set("get", "post", "put", "delete", "patch", "head", "options", "websocket", "trace")
  private val RouteNames   = Set("route", "api_route") ++ Verbs
  private val FirstText    = """(?s)^\s*(?:(?:path|rule)\s*=\s*)?[rbu]?["']([^"']*)["']""".r
  private val NamedPath    = """(?s)\b(?:path|rule)\s*=\s*[rbu]?["']([^"']*)["']""".r
  private val Methods      = """(?s)\bmethods\s*=\s*[\[\(\{]([^\]\)\}]*)""".r
  private val Quoted       = """["'](\w+)["']""".r
  private val Depends      = """(?:Depends|Security)\(\s*([\w.]+)""".r
  private val Prefix       = """(?s)\b(?:url_prefix|prefix)\s*=\s*["']([^"']*)["']""".r
  private val Applications = Set("Flask", "FastAPI")
  private val Groups       = Set("Blueprint", "APIRouter", "Namespace")

  private lazy val python = project.methods.filter(_.filename.endsWith(".py"))
  private lazy val pythonCalls =
      project.callsByFile.toList.filter(_._1.endsWith(".py")).sortBy(_._1).flatMap(_._2)

  /** An application or a blueprint: `bp = Blueprint("b", __name__, url_prefix="/b")`. */
  private case class Group(name: String, file: String, kind: String, made: Call)

  private lazy val groups: List[Group] =
      pythonCalls.filter(_.name == "<operator>.assignment").flatMap { a =>
          for
            name <- argument(a, 1).collect { case i: Identifier => i.name }
            made <- argument(a, 2).collect {
                case c: Call if Applications(c.name) || Groups(c.name) => c
            }
          yield Group(name, fileOf(a), made.name, made)
      }

  private def group(receiver: String, file: String): Option[Group] =
    val name  = receiver.split('.').last
    val named = groups.filter(_.name == name)
    named.find(_.file == file).orElse(Option.when(named.sizeIs == 1)(named.head))

  /** The prefixes that `register_blueprint` and `include_router` give a group. */
  private def mounted(of: Group): List[String] =
    val found = pythonCalls
        .filter(c => c.name == "register_blueprint" || c.name == "include_router")
        .flatMap { c =>
            argument(c, 1).map(_.code).filter { added =>
              val parts = added.split('.')
              parts.last == of.name && (parts.sizeIs < 2 ||
                  of.file.endsWith(parts(parts.length - 2) + ".py"))
            }.map(_ => Prefix.findFirstMatchIn(c.code).map(_.group(1)).getOrElse(""))
        }
    if found.isEmpty then List("") else found.distinct

  private def dependencies(text: String, at: AstNode, how: String, wide: Boolean) =
      Depends.findAllMatchIn(text).map(_.group(1)).toList.map { name =>
          Protection(
            name,
            how,
            s"Depends($name)",
            fileOf(at),
            lineOf(at),
            project.function(name.split('.').last, fileOf(at)),
            wide
          )
      }

  private def decoratorProtection(a: Annotation, m: Method, how: String, wide: Boolean) =
    val name = a.code match
      case Decorator(name, _) => name
      case other              => other.stripPrefix("@")
    Protection(
      name,
      how,
      SourceText.line(a.code),
      m.filename,
      a.lineNumber.map(_.toInt).getOrElse(lineOf(m)),
      project.function(name.split('.').last, m.filename),
      wide
    )

  /** `@app.before_request` and `@app.middleware("http")`, with what they were set on. */
  private lazy val hooks: List[(Option[Group], Protection)] =
      python.flatMap { m =>
          m.annotation.l.flatMap { a =>
              a.code match
                case Decorator(name, _)
                    if name.matches(".*\\.(before_request|before_app_request|middleware)") =>
                    val receiver = name.substring(0, name.lastIndexOf('.'))
                    val on       = group(receiver, m.filename)
                    val whole = name.endsWith("before_app_request") ||
                        on.forall(g => Applications(g.kind))
                    val own = Protection(
                      m.name,
                      "middleware",
                      SourceText.line(a.code),
                      m.filename,
                      lineOf(m),
                      Some(m),
                      wide = whole
                    )
                    List((if whole then None else on) -> own)
                case _ => Nil
          }
      }

  /** What stands before the routes of a receiver: its own dependencies and hooks. */
  private def ofReceiver(receiver: String, file: String): List[Protection] =
    val own = group(receiver, file)
    val set = own.toList.flatMap { g =>
      val wide = Applications(g.kind)
      dependencies(g.made.code, g.made, if wide then "middleware" else "prefix", wide)
    }
    // What the application has applies to the routes of its groups too.
    val application = groups.filter(g => Applications(g.kind) && !own.contains(g))
        .filter(_ => own.exists(g => !Applications(g.kind)))
        .flatMap(g => dependencies(g.made.code, g.made, "middleware", true))
    set ++ application ++ hooks.collect {
        case (on, p) if on.forall(g => own.contains(g)) => p
    }

  private def parameterDependencies(m: Method): List[Protection] =
      m.parameter.l.flatMap { p =>
        val name = s"<default>${m.name}.${p.name}"
        project.callsByFile.getOrElse(m.filename, Nil).find(c =>
            c.name == "<operator>.assignment" && argument(c, 1).exists(_.code == name)
        ).flatMap(argument(_, 2)).toList
            .flatMap(value => dependencies(value.code, value, "annotation", false))
      }

  private def join(prefix: String, path: String): String =
      if prefix.isEmpty then path else prefix.stripSuffix("/") + "/" + path.stripPrefix("/")

  private def decorated: List[Route] =
      python.flatMap { m =>
        val annotations = m.annotation.l
        val routes = annotations.flatMap { a =>
            a.code match
              case Decorator(name, args)
                  if name.contains('.') && RouteNames(name.split('.').last) && args != null =>
                  Some((a, name, args))
              case _ => None
        }
        if routes.isEmpty then Nil
        else
          val others = annotations.filterNot(a => routes.exists(_._1 == a))
              .filterNot(_.code.startsWith("@wraps("))
              .map(a => decoratorProtection(a, m, "annotation", false))
          routes.flatMap { (a, name, args) =>
            val receiver = name.substring(0, name.lastIndexOf('.'))
            val verb     = name.split('.').last
            val path = FirstText.findFirstMatchIn(args).orElse(NamedPath.findFirstMatchIn(args))
                .map(_.group(1))
            if path.isEmpty then
              cannot(s"the path of the route at ${m.filename}:${lineOf(m)} is not a fixed text")
            val verbs =
                if Verbs(verb) then List(verb.toUpperCase)
                else
                  Methods.findFirstMatchIn(args).map(found =>
                      Quoted.findAllMatchIn(found.group(1)).map(_.group(1).toUpperCase).toList
                  ).filter(_.nonEmpty).getOrElse(List("GET"))
            val own      = group(receiver, m.filename)
            val prefixes = own.map(mounted).getOrElse(List(""))
            val inner = own.flatMap(g => Prefix.findFirstMatchIn(g.made.code).map(_.group(1)))
                .getOrElse("")
            val before = ofReceiver(receiver, m.filename) ++ others ++
                dependencies(args, a, "middleware", false) ++ parameterDependencies(m)
            for
              verb  <- verbs
              outer <- prefixes
            yield Route(
              Some(verb),
              path.map(p => join(join(outer, inner), p)),
              m.name,
              List(m),
              m.filename,
              lineOf(m),
              before
            )
          }
        end if
      }

  // ------------------------------------------------------------------ Django

  private lazy val urlFiles: Set[String] =
      pythonCalls.filter(c =>
          c.name == "<operator>.assignment" && argument(c, 1).exists(_.code == "urlpatterns")
      ).map(fileOf).toSet

  private lazy val patterns: List[Call] =
      pythonCalls.filter(c => urlFiles(fileOf(c)) && Set("path", "re_path", "url")(c.name))
          .filter(c => argument(c, 1).isDefined && argument(c, 2).isDefined)

  /** The file that a dotted module name such as `shop.urls` is. */
  private def moduleFile(module: String): Option[String] =
    val path = module.replace('.', '/')
    val all  = project.methodsByFile.keys.toList.sorted
    all.find(f => f == s"$path.py" || f.endsWith(s"/$path.py"))
        .orElse(all.find(f => f == s"$path/__init__.py" || f.endsWith(s"/$path/__init__.py")))

  private def prefixesOf(file: String, depth: Int = 0): List[String] =
    val above = patterns.flatMap { c =>
        argument(c, 2).collect {
            case i: Call if i.name == "include" =>
                argument(i, 1).flatMap(literal).flatMap(moduleFile)
        }.flatten.filter(_ == file).map(_ => c)
    }
    if above.isEmpty || depth > 4 then List("")
    else
      above.flatMap { c =>
        val own = argument(c, 1).flatMap(literal).getOrElse("")
        prefixesOf(fileOf(c), depth + 1).map(p => join(p, own))
      }

  /** What a pattern runs: the decorators around the view, its name and the module it is in. */
  private case class View(
    wrapped: List[Protection],
    qualifier: String,
    name: String,
    isClass: Boolean
  )

  private def view(e: Expression, depth: Int = 0): Option[View] =
      if depth > 8 then None
      else
        e match
          case b: Block =>
              b.astChildren.l.lastOption.collect { case x: Expression => x }
                  .flatMap(view(_, depth + 1))
          case c: Call if c.name == "as_view" =>
              argument(c, 0).flatMap(view(_, depth + 1)).map(_.copy(isClass = true))
          case i: Identifier if guards.isTemporary(i.name) =>
              guards.definitionsFor(i).flatMap(argument(_, 2)).headOption
                  .flatMap(view(_, depth + 1))
          case i: Identifier => Some(View(Nil, "", i.name, false))
          case c: Call if guards.isAccess(c) =>
              argument(c, 2).map(f => View(Nil, argument(c, 1).fold("")(_.code), f.code, false))
          case c: Call if !guards.isOperator(c) && c.name != "include" =>
              // `login_required(views.show)`; a reference to the function can follow the argument.
              argument(c, 1).flatMap(view(_, depth + 1)).map { v =>
                  v.copy(wrapped =
                      Protection(
                        c.name,
                        "annotation",
                        code(c),
                        fileOf(c),
                        lineOf(c),
                        project.function(c.name, fileOf(c))
                      ) :: v.wrapped
                  )
              }
          case _ => None

  /** The files that a qualifier such as `views` can stand for, seen from a file. */
  private def near(candidates: List[String], from: String, qualifier: String): List[String] =
    val folder = from.take(from.lastIndexOf('/') + 1)
    val name   = if qualifier.isEmpty then "views" else qualifier.split('.').last
    val own    = candidates.filter(_ == s"$folder$name.py")
    val named  = candidates.filter(f => f == s"$name.py" || f.endsWith(s"/$name.py"))
    if own.nonEmpty then own else if named.nonEmpty then named else candidates

  private lazy val middleware: List[Protection] =
      pythonCalls.filter(c =>
          c.name == "<operator>.assignment" &&
              argument(c, 1).exists(a => a.code == "MIDDLEWARE" || a.code == "MIDDLEWARE_CLASSES")
      ).flatMap { a =>
          argument(a, 2).toList.flatMap(_.ast.isLiteral.l).map { l =>
            val dotted = guards.unquote(l.code)
            val name   = dotted.split('.').last
            val own = project.methods.find(m =>
                (m.name == "__call__" || m.name == "process_request" ||
                    m.name == "process_view") && m.typeDecl.name.l.contains(name)
            )
            Protection(
              dotted,
              "middleware",
              l.code,
              fileOf(l),
              lineOf(l),
              own,
              wide = true,
              conduct = Conduct(None, None, Option.when(own.isEmpty)(dotted))
            )
          }
      }

  private def django: List[Route] =
      patterns.flatMap { c =>
        val file = fileOf(c)
        val own  = argument(c, 1).flatMap(literal)
        val at   = s"$file:${lineOf(c)}"
        if own.isEmpty then cannot(s"the path of the URL pattern at $at is not a fixed text")
        argument(c, 2) match
          case Some(i: Call) if i.name == "include" =>
              if argument(i, 1).flatMap(literal).flatMap(moduleFile).isEmpty then
                cannot(s"what the URL pattern at $at includes is not in this atom: ${code(i)}")
              Nil
          case Some(expression) =>
              val paths = own.fold(List(Option.empty[String]))(p =>
                  prefixesOf(file).map(prefix => Some("/" + join(prefix, p).stripPrefix("/")))
              )
              view(expression).fold {
                  cannot(s"the view of the URL pattern at $at could not be resolved")
                  List.empty[Route]
              }(v => viewRoutes(v, c, paths))
          case None => Nil
      }

  private def viewRoutes(v: View, pattern: Call, paths: List[Option[String]]): List[Route] =
    val file = fileOf(pattern)
    val at   = s"$file:${lineOf(pattern)}"
    def unresolved =
      cannot(s"the view ${v.name} of the URL pattern at $at could not be resolved")
      paths.map(p => Route(None, p, v.name, Nil, file, lineOf(pattern), middleware ++ v.wrapped))
    if v.isClass then
      val types = project.cpg.typeDecl.nameExact(v.name).filterNot(_.isExternal).l
      val files = near(types.map(_.filename), file, v.qualifier)
      types.filter(t => files.contains(t.filename)) match
        case List(t) =>
            val inherited = t.inheritsFromTypeFullName.l.filter(_.endsWith("Mixin")).map(base =>
                Protection(
                  base.split('.').last,
                  "class",
                  base,
                  t.filename,
                  t.lineNumber.map(_.toInt).getOrElse(0),
                  None
                )
            )
            val set = project.callsByFile.getOrElse(t.filename, Nil).filter(a =>
                a.name == "<operator>.assignment" &&
                    argument(a, 1).exists(x =>
                        x.code.matches("(.*\\.)?(permission|authentication)_classes")
                    ) && guards.methodOf(a).exists(_.typeDecl.name.l.contains(v.name))
            ).map(a => project.protection(argument(a, 1).fold("")(_.code), "class", a, None))
            val handlers = python.filter(m =>
                m.filename == t.filename && m.typeDecl.fullName.l.contains(t.fullName) &&
                    Verbs(m.name)
            )
            if handlers.isEmpty then unresolved
            else
              for
                m    <- handlers
                path <- paths
              yield Route(
                Some(m.name.toUpperCase),
                path,
                s"${v.name}.${m.name}",
                List(m),
                t.filename,
                lineOf(m),
                middleware ++ v.wrapped ++ inherited ++ set ++
                    m.annotation.l.map(decoratorProtection(_, m, "annotation", false))
              )
        case _ => unresolved
      end match
    else
      val functions = project.methodsByName.getOrElse(v.name, Nil)
          .filter(m => m.filename.endsWith(".py") && m.typeDecl.name.l.forall(_ == m.name))
      val files = near(functions.map(_.filename), file, v.qualifier)
      functions.filter(m => files.contains(m.filename)) match
        case List(m) =>
            val own = m.annotation.l
            val api = own.map(_.code).collectFirst {
                case Decorator(name, args)
                    if args != null && (name == "api_view" || name == "require_http_methods") =>
                    Quoted.findAllMatchIn(args).map(_.group(1).toUpperCase).toList
            }.getOrElse(own.map(_.code).collectFirst {
                case "@require_POST" => List("POST")
                case "@require_GET"  => List("GET")
            }.getOrElse(Nil))
            val verbs = if api.isEmpty then List(None) else api.map(Some(_))
            for
              verb <- verbs
              path <- paths
            yield Route(
              verb,
              path,
              m.name,
              List(m),
              m.filename,
              lineOf(m),
              middleware ++ v.wrapped ++ own.map(decoratorProtection(_, m, "annotation", false))
            )
        case _ => unresolved
      end match
    end if
  end viewRoutes

  def routes: List[Route] =
    pythonCalls.filter(c => c.name == "register" && c.code.matches("(?s).*router\\.register\\(.*"))
        .foreach(c =>
            cannot(s"the routes that ${code(c)} makes at ${fileOf(c)}:${lineOf(c)} are not listed")
        )
    decorated ++ django
end PythonRoutes
