package io.appthreat.chennai.engine.handlers

import io.shiftleft.codepropertygraph.generated.nodes.*
import io.shiftleft.semanticcpg.language.*

/** The routes of Spring and of JAX-RS, with the annotations of the method and of its class. */
final class JavaRoutes(project: AccessProject) extends RouteFinder:
  import project.{cannot, guards}
  import guards.{fileOf, lineOf}

  private val Parsed = """(?s)^@([\w.]+)\s*(?:\((.*)\))?$""".r
  private val Spring = Map(
    "GetMapping"     -> "GET",
    "PostMapping"    -> "POST",
    "PutMapping"     -> "PUT",
    "DeleteMapping"  -> "DELETE",
    "PatchMapping"   -> "PATCH",
    "RequestMapping" -> ""
  )
  private val JaxRs = Set("GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS")

  /** Annotations of Java, Spring and its documentation that say what a class or method is, and
    * cannot keep a request out.
    */
  private val Ignored = Set(
    "Override",
    "Deprecated",
    "SuppressWarnings",
    "ResponseBody",
    "ResponseStatus",
    "RestController",
    "Controller",
    "RequestMapping",
    "CrossOrigin",
    "Service",
    "Component",
    "Produces",
    "Consumes",
    "Tag",
    "Api",
    "ApiOperation",
    "Operation",
    "ApiResponse",
    "ApiResponses",
    "Slf4j",
    "RequiredArgsConstructor",
    "AllArgsConstructor",
    "NoArgsConstructor"
  )
  private val NamedPaths  = """(?s)\b(?:value|path)\s*=\s*(\{[^}]*\}|"[^"]*")""".r
  private val FirstPaths  = """(?s)^\s*(\{[^}]*\}|"[^"]*")""".r
  private val Text        = "\"([^\"]*)\"".r
  private val RequestVerb = """RequestMethod\.(\w+)""".r

  private case class Note(name: String, arguments: String, node: Annotation)

  private def notes(all: List[Annotation]): List[Note] =
      all.map { a =>
          a.code match
            case Parsed(name, args) =>
                Note(name.split('.').last, Option(args).getOrElse(""), a)
            case other => Note(other.stripPrefix("@"), "", a)
      }

  private def paths(note: Note): List[String] =
      NamedPaths.findFirstMatchIn(note.arguments)
          .orElse(FirstPaths.findFirstMatchIn(note.arguments))
          .map(found => Text.findAllMatchIn(found.group(1)).map(_.group(1)).toList)
          .getOrElse(Nil)

  private def isMapping(n: Note): Boolean = Spring.contains(n.name) || JaxRs(n.name)

  private def protection(n: Note, how: String, file: String, fallback: Int): Protection =
      Protection(
        n.name,
        how,
        SourceText.line(n.node.code),
        file,
        n.node.lineNumber.map(_.toInt).getOrElse(fallback),
        None,
        // The annotation of a library is all that is here of it.
        conduct = Conduct(
          None,
          None,
          Some(n.node.fullName).filter(full =>
              full.contains(".") && project.cpg.typeDecl.fullNameExact(full)
                  .filterNot(_.isExternal).isEmpty
          )
        )
      )

  private def join(prefix: String, path: String): String =
      "/" + List(prefix, path).map(_.stripPrefix("/").stripSuffix("/")).filter(_.nonEmpty)
          .mkString("/")

  private def unlisted(): Unit =
    val security = project.callsByFile.toList.filter(_._1.endsWith(".java")).flatMap(_._2)
        .filter(c =>
            Set(
              "authorizeRequests",
              "authorizeHttpRequests",
              "requestMatchers",
              "antMatchers",
              "securityMatcher",
              "addFilterBefore",
              "addInterceptor"
            )(c.name)
        )
    security.distinctBy(c => (fileOf(c), guards.methodOf(c).map(_.name))).sortBy(fileOf)
        .foreach(c =>
            cannot(
              s"rules that are set in code are not applied to the routes: ${fileOf(c)}:${lineOf(c)}"
            )
        )
    project.cpg.typeDecl.filterNot(_.isExternal).filter(t =>
        t.inheritsFromTypeFullName.exists(
          _.matches(".*(Filter|HandlerInterceptor|ContainerRequestFilter)(Adapter)?$")
        )
    ).l.foreach(t =>
        cannot(
          s"the filter ${t.name} in ${t.filename}:${t.lineNumber.getOrElse(0)} is not applied to " +
              "the routes"
        )
    )
  end unlisted

  def routes: List[Route] =
    val methods = project.methods.filter(_.filename.endsWith(".java"))
    if methods.nonEmpty then unlisted()
    methods.flatMap { m =>
      val own     = notes(m.annotation.l)
      val mapping = own.filter(isMapping)
      // JAX-RS can have the path alone on a method that finds a sub-resource.
      if mapping.isEmpty then Nil
      else
        val owner  = m.typeDecl.l.headOption
        val ofType = notes(owner.toList.flatMap(_.annotation.l))
        val prefixes = ofType.filter(n => n.name == "RequestMapping" || n.name == "Path")
            .flatMap(paths) match
          case Nil   => List("")
          case found => found
        val typeLine = owner.flatMap(_.lineNumber.map(_.toInt)).getOrElse(0)
        val before = ofType
            .filterNot(n => n.name == "RequestMapping" || n.name == "Path" || Ignored(n.name))
            .map(protection(_, "class", m.filename, typeLine)) ++
            own.filterNot(n => isMapping(n) || n.name == "Path" || Ignored(n.name))
                .map(protection(_, "annotation", m.filename, lineOf(m)))
        mapping.flatMap { note =>
          val verbs =
              if JaxRs(note.name) then List(Some(note.name))
              else if note.name == "RequestMapping" then
                RequestVerb.findAllMatchIn(note.arguments).map(_.group(1)).toList match
                  case Nil   => List(None)
                  case found => found.map(Some(_))
              else List(Some(Spring(note.name)))
          val written = if JaxRs(note.name) then own.filter(_.name == "Path").flatMap(paths)
          else paths(note)
          // A path given by a constant is not a path of no text.
          val unfixed = written.isEmpty && !JaxRs(note.name) &&
              note.arguments.matches("(?s).*(\\b(value|path)\\s*=|^\\s*[A-Za-z_]).*") &&
              !note.arguments.matches("(?s)^\\s*(method|produces|consumes|params|headers)\\b.*")
          if unfixed then
            cannot(s"the path of the route at ${m.filename}:${lineOf(m)} is not a fixed text")
          val fixed = if written.isEmpty then List("") else written
          for
            verb   <- verbs
            prefix <- prefixes
            path   <- fixed
          yield Route(
            verb,
            Option.when(!unfixed)(join(prefix, path)),
            owner.fold(m.name)(t => s"${t.name}.${m.name}"),
            List(m),
            m.filename,
            lineOf(m),
            before
          )
        }
      end if
    }
  end routes
end JavaRoutes
