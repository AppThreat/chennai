package io.appthreat.chennai.engine

import io.appthreat.chennai.engine.handlers.{
    AccessHandler,
    AlgoHandler,
    CallHandler,
    DetailHandler,
    EnrichHandler,
    EvalHandler,
    EvalResults,
    FlowHandler,
    GraphHandler,
    GuardHandler,
    QueryHandler,
    SummaryHandler,
    TraceHandler
}
import io.circe.Json
import io.shiftleft.codepropertygraph.generated.nodes.StoredNode

import java.io.{BufferedReader, PrintStream}
import scala.util.{Failure, Success, Try}

/** stdio NDJSON server: reads one request per line from `in`, writes one response per line to
  * `out`. Designed to be spawned as a child process by the Rust TUI.
  *
  * A native-image engine cannot run the REPL, so on its first REPL-backed command it hands the open
  * atom to a [[JvmEngine]] and forwards every request to it from then on.
  */
final class Server(
  session: AtomSession,
  in: BufferedReader,
  out: PrintStream,
  launcher: JvmEngine.Launcher = new JvmEngine.Launcher()
):

  private var jvmEngine: Option[JvmEngine] = None

  /** The whole results of the latest evaluations on the open atom. */
  private val results = EvalResults()

  /** The atom open in the JVM engine, to take back if it stops. */
  private var handedOver: Option[Server.Atom] = None

  def run(): Unit =
      try
        var line = in.readLine()
        while line != null do
          if line.trim.nonEmpty then
            out.println(respond(line).noSpaces)
            out.flush()
          line = in.readLine()
      finally jvmEngine.foreach(_.stop())

  private def respond(line: String): Json =
      Request.fromLine(line) match
        case Left(err) => Response.error(0, err)
        case Right(req) =>
            Guarded(route(req, line)).left.map(err =>
                Response.error(req.id, s"${req.cmd} failed: $err")
            ).merge

  private def route(req: Request, line: String): Json =
      jvmEngine match
        case Some(engine) => forward(engine, req, line)
        case None if JvmEngine.inNativeImage && needsRepl(req) && session.path.isDefined =>
            handOver(req, line)
        case None => dispatch(req)

  private def needsRepl(req: Request): Boolean =
      req.cmd match
        case "eval" | "complete" => true
        case "raw" | "graph"     => req.args.hcursor.get[Boolean]("rerun").contains(true)
        case "flows"             => FlowHandler.needsRepl(req.args.hcursor)
        case _                   => false

  private def handOver(req: Request, line: String): Json =
      launcher.start() match
        case Left(err) =>
            Response.error(req.id, s"${req.cmd} needs a JVM in the native engine: $err")
        case Right(engine) =>
            val atom = Server.Atom(session.path.getOrElse(""), session.sourceRoot)
            session.close()
            engine.open(atom.path, atom.sourceRoot) match
              case Right(()) =>
                  jvmEngine = Some(engine)
                  handedOver = Some(atom)
                  forward(engine, req, line)
              case Left(err) =>
                  engine.stop()
                  reopen(atom)
                  Response.error(req.id, s"the JVM engine could not open the atom: $err")

  private def forward(engine: JvmEngine, req: Request, line: String): Json =
      engine.send(line) match
        case Right(reply) =>
            if JvmEngine.succeeded(reply) then
              req.cmd match
                case "open" =>
                    val c = req.args.hcursor
                    handedOver = c.get[String]("path").toOption.map(
                      Server.Atom(_, c.get[String]("sourceRoot").toOption)
                    )
                case "close" => handedOver = None
                case _       => ()
            reply
        case Left(err) =>
            // Take the atom back, so the commands that do not need the REPL keep working.
            jvmEngine = None
            engine.stop()
            handedOver.foreach(reopen)
            handedOver = None
            Response.error(req.id, s"the JVM engine stopped ($err)")

  private def reopen(atom: Server.Atom): Unit =
      session.open(atom.path, atom.sourceRoot).failed.foreach(ex =>
          System.err.println(s"warning: could not reopen ${atom.path}: ${ex.getMessage}")
      )

  private def dispatch(req: Request): Json =
      req.cmd match
        case "open" => handleOpen(req)
        case "close" =>
            session.close()
            results.clear()
            Response.ok(req.id, Json.obj("closed" -> Json.True))
        case "summary"  => withCpg(req)(cpg => Response.ok(req.id, SummaryHandler.summary(cpg)))
        case "query"    => handleQuery(req)
        case "flows"    => handleFlows(req)
        case "complete" => handleComplete(req)
        case "eval"     => handleEval(req)
        case "raw"      => handleRaw(req)
        case "graph"    => handleGraph(req)
        case "detail"   => handleDetail(req)
        case "algo"     => handleAlgo(req)
        case "enrich"   => handleEnrich(req)
        case "guards"   => handleGuards(req)
        case "calls"    => handleCalls(req)
        case "trace"    => handleTrace(req)
        case "access"   => handleAccess(req)
        case "ping"     => Response.ok(req.id, Json.obj("pong" -> Json.True))
        case other      => Response.error(req.id, s"unknown command: $other")

  private def handleOpen(req: Request): Json =
    val c          = req.args.hcursor
    val pathOpt    = c.get[String]("path").toOption
    val sourceRoot = c.get[String]("sourceRoot").toOption
    pathOpt match
      case None => Response.error(req.id, "open requires 'path' argument")
      case Some(path) =>
          results.clear()
          session.open(path, sourceRoot) match
            case Success(cpg) =>
                Response.ok(
                  req.id,
                  Json.obj(
                    "path"     -> Json.fromString(path),
                    "language" -> Json.fromString(Try(cpgLanguage(cpg)).getOrElse("unknown"))
                  )
                )
            case Failure(ex) => Response.error(req.id, s"failed to open atom: ${ex.getMessage}")

  private def handleQuery(req: Request): Json =
    val c       = req.args.hcursor
    val kind    = c.get[String]("kind").toOption
    val pattern = c.get[String]("pattern").toOption
    val offset  = c.get[Int]("offset").getOrElse(0)
    val limit   = c.get[Int]("limit").getOrElse(2000)
    kind match
      case None => Response.error(req.id, "query requires 'kind' argument")
      case Some(k) =>
          withCpg(req)(cpg =>
              Response.ok(req.id, QueryHandler.query(cpg, k, pattern, offset, limit))
          )

  private def handleFlows(req: Request): Json =
      session.cpg match
        case None => Response.error(req.id, "no atom open; send 'open' first")
        case Some(cpg) =>
            session.replBridge match
              case None => Response.error(req.id, "no atom open; send 'open' first")
              case Some(bridge) =>
                  Try(FlowHandler.flows(cpg, bridge, req.args.hcursor)) match
                    case Success(Right(flowSet)) => Response.ok(req.id, flowSet)
                    case Success(Left(err))      => Response.error(req.id, err)
                    case Failure(ex) => Response.error(req.id, s"flows failed: ${ex.getMessage}")

  private def handleComplete(req: Request): Json =
    val c      = req.args.hcursor
    val line   = c.get[String]("line").getOrElse("")
    val cursor = c.get[Int]("cursor").getOrElse(line.length)
    session.replBridge match
      case None => Response.error(req.id, "no atom open; send 'open' first")
      case Some(bridge) =>
          bridge.complete(line, cursor) match
            case Right(items) =>
                Response.ok(
                  req.id,
                  Json.obj("completions" -> Json.arr(items.map(Json.fromString)*))
                )
            case Left(err) => Response.error(req.id, err)

  private def handleEval(req: Request): Json =
    val expr = req.args.hcursor.get[String]("expr").toOption.map(_.trim).filter(_.nonEmpty)
    expr match
      case None => Response.error(req.id, "eval requires a non-empty 'expr' argument")
      case Some(e) =>
          session.replBridge match
            case None => Response.error(req.id, "no atom open; send 'open' first")
            case Some(bridge) =>
                EvalHandler.eval(bridge, e, results) match
                  case Right(table) => Response.ok(req.id, table)
                  case Left(err)    => Response.error(req.id, err)

  /** The whole result of an expression: the one that was kept when it was evaluated, or, only with
    * `rerun`, that of evaluating it again. Nothing when neither is there.
    */
  private def whole(req: Request): Either[String, Option[Json]] =
      req.args.hcursor.get[String]("expr").toOption.map(_.trim).filter(_.nonEmpty) match
        case None => Left(s"${req.cmd} requires a non-empty 'expr' argument")
        case Some(expr) =>
            if session.cpg.isEmpty then Left("no atom open; send 'open' first")
            else
              results.get(expr) match
                case Some(json) => Right(Some(json))
                case None =>
                    session.replBridge.filter(_ =>
                        req.args.hcursor.get[Boolean]("rerun").contains(true)
                    ) match
                      case None         => Right(None)
                      case Some(bridge) => EvalHandler.whole(bridge, expr, results).map(Some(_))

  private def notKept(req: Request): Json =
      Response.ok(req.id, Json.obj("kept" -> Json.False))

  private def handleRaw(req: Request): Json =
      whole(req) match
        case Left(err)   => Response.error(req.id, err)
        case Right(None) => notKept(req)
        case Right(Some(json)) =>
            Response.ok(req.id, Json.obj("kept" -> Json.True, "result" -> json))

  /** The nodes and edges of a structured query (`kind`, `pattern`) or of an expression (`expr`). */
  private def handleGraph(req: Request): Json =
    val c     = req.args.hcursor
    val limit = c.get[Int]("limit").getOrElse(GraphHandler.DefaultLimit)
    session.cpg match
      case None => Response.error(req.id, "no atom open; send 'open' first")
      case Some(cpg) =>
          def answer(nodes: Either[String, Iterator[StoredNode]]): Json =
              nodes match
                case Left(err)    => Response.error(req.id, err)
                case Right(found) => Response.ok(req.id, GraphHandler.graph(found, limit))
          withCpg(req)(_ =>
              c.get[String]("kind").toOption match
                case Some(kind) =>
                    answer(GraphHandler.nodesOf(cpg, kind, c.get[String]("pattern").toOption))
                case None =>
                    whole(req) match
                      case Left(err)         => Response.error(req.id, err)
                      case Right(None)       => notKept(req)
                      case Right(Some(json)) => answer(GraphHandler.nodesOf(cpg, json))
          )
  end handleGraph

  private def handleDetail(req: Request): Json =
    val c    = req.args.hcursor
    val kind = c.get[String]("kind").getOrElse("")
    val key  = c.get[String]("key").getOrElse("")
    val file = c.get[String]("file").toOption
    val line = c.get[Int]("line").toOption
    if kind.isEmpty || key.isEmpty then
      Response.error(req.id, "detail requires 'kind' and 'key' arguments")
    else
      withCpg(req)(cpg =>
          Response.ok(
            req.id,
            DetailHandler.detail(
              cpg,
              kind,
              key,
              file,
              line,
              session.path.getOrElse(""),
              session.sourceRoot
            )
          )
      )
  end handleDetail

  private def handleEnrich(req: Request): Json =
    val bomPath = req.args.hcursor.get[String]("bom").toOption
    bomPath match
      case None => Response.error(req.id, "enrich requires a 'bom' argument (path to SBOM file)")
      case Some(path) =>
          withCpg(req)(cpg =>
              EnrichHandler.enrich(cpg, path) match
                case Right(json) => Response.ok(req.id, json)
                case Left(err)   => Response.error(req.id, err)
          )

  private def handleGuards(req: Request): Json =
      withCpg(req)(cpg =>
          GuardHandler.command(cpg, req.args.hcursor) match
            case Right(json) => Response.ok(req.id, json)
            case Left(err)   => Response.error(req.id, err)
      )

  private def handleCalls(req: Request): Json =
      withCpg(req)(cpg =>
          CallHandler.command(cpg, req.args.hcursor) match
            case Right(json) => Response.ok(req.id, json)
            case Left(err)   => Response.error(req.id, err)
      )

  private def handleTrace(req: Request): Json =
      withCpg(req)(cpg =>
          TraceHandler.command(cpg, req.args.hcursor, session.sourceRoot, session.path) match
            case Right(json) => Response.ok(req.id, json)
            case Left(err)   => Response.error(req.id, err)
      )

  private def handleAccess(req: Request): Json =
      withCpg(req)(cpg =>
          Response.ok(req.id, AccessHandler.command(cpg, session.sourceRoot, session.path))
      )

  private def handleAlgo(req: Request): Json =
      withCpg(req)(cpg =>
          AlgoHandler.algo(cpg, req.args.hcursor) match
            case Right(table) => Response.ok(req.id, table)
            case Left(err)    => Response.error(req.id, err)
      )

  private def withCpg(req: Request)(f: io.shiftleft.codepropertygraph.Cpg => Json): Json =
      session.cpg match
        case Some(cpg) =>
            Try(f(cpg)) match
              case Success(json) => json
              case Failure(ex)   => Response.error(req.id, s"command failed: ${ex.getMessage}")
        case None => Response.error(req.id, "no atom open; send 'open' first")

  private def cpgLanguage(cpg: io.shiftleft.codepropertygraph.Cpg): String =
    import io.shiftleft.semanticcpg.language.*
    cpg.metaData.language.headOption.getOrElse("unknown")
end Server

object Server:
  private final case class Atom(path: String, sourceRoot: Option[String])
