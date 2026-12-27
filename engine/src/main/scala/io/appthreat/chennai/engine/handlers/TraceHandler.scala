package io.appthreat.chennai.engine.handlers

import io.appthreat.dataflowengineoss.language.Path
import io.circe.Json
import io.shiftleft.codepropertygraph.Cpg
import io.shiftleft.codepropertygraph.generated.nodes.*
import io.shiftleft.semanticcpg.language.*

import scala.collection.mutable
import scala.util.Try

/** `trace`: from a dangerous call back to where its value comes from, with every check of the value
  * and every call that changes it on the way, each with its code.
  *
  * These are facts and no verdicts. What cannot be told is `null`.
  */
object TraceHandler:

  private val DefaultSources = Seq("framework-input", "framework-route", "cli-source")

  private val DefaultTake  = 100
  private val DefaultLimit = 10

  /** The most matching calls without a path that are listed. */
  private val MaxUnreached = 100

  /** What a tag of a sink says about the text that a value stands in. */
  private val Kinds = List(
    "sql"   -> Set("sql"),
    "shell" -> Set("shell-exec"),
    "path"  -> Set("path-traversal", "file-io"),
    "url"   -> Set("ssrf", "http-client", "http"),
    "html"  -> Set("framework-output"),
    "code"  -> Set("code-execution", "template-injection", "reflection")
  )

  private val Concatenations = Set(
    "<operator>.addition",
    "<operator>.formatString",
    "<operator>.stringExpression",
    "<operator>.encaps",
    "<operator>.concat",
    "encaps"
  )

  private val Placeholder = """%[sdrif]|\{[^{}]*\}""".r

  def command(
    cpg: Cpg,
    args: io.circe.HCursor,
    sourceRoot: Option[String],
    atomPath: Option[String]
  ): Either[String, Json] =
    val sinkArgs = args.downField("sink")
    val name     = sinkArgs.get[String]("name").toOption.filter(_.nonEmpty)
    val file     = sinkArgs.get[String]("file").toOption.filter(_.nonEmpty)
    val line     = sinkArgs.get[Int]("line").toOption
    if name.isEmpty && (file.isEmpty || line.isEmpty) then
      return Left("trace requires 'sink' with 'name', or with 'file' and 'line'")
    val guards = Guards(cpg)
    val named  = name.map(n => FlowHandler.isNamed(Seq(n)))
    val calls = cpg.call.l.filter { c =>
        named.forall(is => c.name == name.get || is(c)) &&
        line.forall(l => guards.lineOf(c) == l) &&
        file.forall(f => sameFile(guards.fileOf(c), f)) &&
        c.name != "import" && (name.isDefined || !guards.isOperator(c))
    }
    if calls.isEmpty then
      return Left(
        "no call matches the sink " +
            List(name, file, line.map(_.toString)).flatten.mkString(" ")
      )
    val sources = args.get[List[String]]("sourceTags").toOption.filter(_.nonEmpty)
        .getOrElse(DefaultSources)
    val take   = args.get[Int]("take").getOrElse(DefaultTake).max(0)
    val offset = args.get[Int]("offset").getOrElse(0).max(0)
    val limit  = args.get[Int]("limit").getOrElse(DefaultLimit).max(0)
    val all    = args.get[Boolean]("all").getOrElse(false)
    Try(FlowHandler.pathsTo(cpg, take, sources, calls, Nil)).toEither.left
        .map(e => Option(e.getMessage).getOrElse(e.toString))
        .map { paths =>
          val unique    = traces(guards, SourceText(cpg, sourceRoot, atomPath), paths, all)
          val shown     = unique.slice(offset, offset + limit).map(_())
          val reached   = paths.flatMap(_.elements.lastOption).toSet
          val unreached = calls.filterNot(reached.contains).take(MaxUnreached)
          Json.obj(
            "calls"  -> Json.fromInt(calls.size),
            "traces" -> Json.arr(shown*),
            "total"  -> Json.fromInt(unique.size),
            "shown"  -> Json.fromInt(shown.size),
            "nextOffset" -> (if offset + shown.size < unique.size then
                               Json.fromInt(offset + shown.size)
                             else Json.Null),
            "capped" -> Json.fromBoolean(take > 0 && paths.sizeIs >= take),
            "unreached" -> Json.arr(unreached.map(c =>
                Json.obj(
                  "code" -> Json.fromString(guards.shownCode(c)),
                  "file" -> Json.fromString(guards.fileOf(c)),
                  "line" -> Json.fromInt(guards.lineOf(c))
                )
            )*)
          )
        }
  end command

  /** The traces of paths that end at a sink, each made when it is asked for. */
  private[engine] def traces(
    guards: Guards,
    source: SourceText,
    paths: List[Path],
    all: Boolean
  ): List[() => Json] =
    val writer = Writer(guards, source, all)
    distinct(guards, paths).map(writer.trace).distinctBy(_._1).map(_._2)

  private def sameFile(found: String, asked: String): Boolean =
    val (a, b) = (found.replace('\\', '/'), asked.replace('\\', '/'))
    a == b || a.endsWith("/" + b) || b.endsWith("/" + a)

  /** The paths without those that are the end of a longer one, the longest first at each sink. */
  private def distinct(guards: Guards, paths: List[Path]): List[Path] =
    def key(p: Path) = p.elements.map(n =>
        s"${guards.fileOf(n)}:${guards.lineOf(n)}:${n.code}"
    ).distinct.mkString("\u0000", "\u0000", "\u0000")
    val keyed  = paths.map(p => p -> key(p)).distinctBy(_._2)
    val bySink = keyed.groupBy(_._1.elements.lastOption)
    keyed.filterNot((p, k) =>
        bySink(p.elements.lastOption).exists((_, longer) =>
            longer.length > k.length && longer.endsWith(k)
        )
    ).map(_._1)

  /** Writes the traces of one request. */
  private final class Writer(guards: Guards, source: SourceText, all: Boolean):
    private val stories = PathStories(guards)
    import guards.{argument, calleesOf, fileOf, lineOf, methodOf}

    private def code(node: AstNode): String = node match
      case p: MethodParameterIn => p.code
      case c: Call              => guards.shownCode(c)
      case n                    => SourceText.line(n.code)

    private def methodName(node: AstNode): String = node match
      case m: MethodParameterIn => Try(m.method.name).getOrElse("")
      case c: CfgNode           => methodOf(c).fold("")(_.name)
      case _                    => ""

    private def place(node: AstNode): List[(String, Json)] = List(
      "file"   -> Json.fromString(fileOf(node)),
      "line"   -> Json.fromInt(lineOf(node)),
      "code"   -> Json.fromString(code(node)),
      "method" -> Json.fromString(methodName(node))
    )

    private def optional[A](value: Option[A])(json: A => Json): Json =
        value.fold(Json.Null)(json)

    private def definitionOf(c: Call): Json =
        source.definition(
          if guards.isOperator(c) then None else calleesOf(c).find(!_.isExternal)
        )

    /** The key of a trace, and the trace. */
    def trace(path: Path): (String, () => Json) =
      val story    = stories.of(path)
      val elements = story.elements
      val sink     = elements.last.asInstanceOf[Call]
      val first    = elements.head
      val ordered = story.ordered.filter {
          case Right(e) => all || e.isChange
          case _        => true
      }.reverse
      val numbered = ordered.zipWithIndex.map((entry, i) => entry -> (i + 1))
      val orderOf  = numbered.collect { case (Right(e), order) => e -> order }.toMap
      val key = (List(first, sink) ++ ordered.map {
          case Left(k)  => k.read.root
          case Right(e) => e.node
      }).map(n => s"${fileOf(n)}:${lineOf(n)}:${n.code}").mkString("\u0000")

      def steps: List[Json] = numbered.map {
          case (Left(k), order) =>
              val changed = story.changesAfter(k, story.events).flatMap(orderOf.get).sorted
              Json.obj(
                (List("order" -> Json.fromInt(order), "role" -> Json.fromString("check")) ++
                    List("kind" -> Json.fromString(k.guard.kind)) ++ place(k.read.root) ++ List(
                      "holds"       -> optional(k.read.holds)(Json.fromBoolean),
                      "proves"      -> optional(k.guard.proves)(Json.fromString),
                      "addressOnly" -> Json.fromBoolean(k.guard.address),
                      "calls" -> Json.arr(k.read.calls.map((c, holds) =>
                          Json.obj(
                            "code"       -> Json.fromString(code(c)),
                            "holds"      -> optional(holds)(Json.fromBoolean),
                            "definition" -> definitionOf(c)
                          )
                      )*),
                      "changesAfter" -> Json.arr(changed.map(Json.fromInt)*)
                    ))*
              )
          case (Right(e), order) =>
              val change = e.call.toList.flatMap(c =>
                  List(
                    "call"       -> Json.fromString(callName(c)),
                    "library"    -> Json.fromBoolean(e.definition.isEmpty),
                    "definition" -> source.definition(e.definition)
                  )
              )
              Json.obj(
                (List(
                  "order" -> Json.fromInt(order),
                  "role"  -> Json.fromString(if e.isChange then "change" else "pass")
                ) ++ place(e.node) ++ change)*
              )
      }

      def json(): Json =
        val method = first match
          case p: MethodParameterIn => Try(Option(p.method)).toOption.flatten
          case c: CfgNode           => methodOf(c)
          case _                    => None
        Json.obj(
          "sink" -> sinkJson(path, sink),
          "source" -> Json.obj(
            (place(first) ++ List(
              "annotations" -> Json.arr(
                method.toList.flatMap(_.annotation.code.l).map(Json.fromString)*
              ),
              "parameter" -> Json.fromBoolean(first.isInstanceOf[MethodParameterIn])
            ))*
          ),
          "steps"       -> Json.arr(steps*),
          "stepsCapped" -> Json.fromBoolean(story.capped)
        )
      (key, () => json())
    end trace

    private def callName(c: Call): String =
        if c.name == "<operator>.cast" then "cast"
        else if c.name == "<init>" then
          c.code.stripPrefix("new ").takeWhile(ch => ch != '(' && ch != '<')
        else c.name

    private def sinkJson(path: Path, sink: Call): Json =
      val entered = FlowHandler.sinkArgument(path)
      val carrier = entered.flatMap((at, named) =>
          sink.argument.l.find(a =>
              if named.isDefined then a.argumentName == named else a.argumentIndex == at
          )
      )
      val tags    = sink.tag.name.l.distinct
      val context = carrier.map(around(path, _)).getOrElse((None, None, None))
      val kind = Kinds.collectFirst { case (kind, of) if tags.exists(of.contains) => kind }
          .getOrElse("other")
      Json.obj(
        (place(sink) ++ List(
          "name"         -> Json.fromString(callName(sink)),
          "tags"         -> Json.arr(tags.map(Json.fromString)*),
          "argument"     -> optional(entered.map(_._1))(Json.fromInt),
          "argumentName" -> optional(entered.flatMap(_._2))(Json.fromString),
          "context" -> Json.obj(
            "kind"   -> Json.fromString(kind),
            "before" -> optional(context._1)(Json.fromString),
            "after"  -> optional(context._2)(Json.fromString),
            "quote"  -> optional(context._3)(c => Json.fromString(c.toString))
          )
        ))*
      )
    end sinkJson

    /** A text that the program writes out: a literal, or a name that has one literal. */
    private def fixedText(e: Expression): Option[String] = e match
      case l: Literal => Some(guards.unquote(l.code))
      case i: Identifier =>
          guards.definitionsFor(i).flatMap(argument(_, 2)).distinct match
            case List(l: Literal) => Some(guards.unquote(l.code))
            case _                => None
      case _ => None

    /** The pieces that a text is put together from, through the variables that hold one. */
    private def pieces(e: Expression, depth: Int): List[Expression] = e match
      case c: Call if Concatenations(c.name) =>
          c.argument.l.flatMap(pieces(_, depth + 1))
      case c: Call if c.name == "<operator>.formattedValue" && c.argument.size == 1 =>
          pieces(c.argument.l.head, depth + 1)
      case i: Identifier if depth < 8 && fixedText(i).isEmpty =>
          guards.definitionsFor(i) match
            case List(a) if a.name == "<operator>.assignment" =>
                argument(a, 2) match
                  case Some(c: Call) if Concatenations(c.name) => pieces(c, depth + 1)
                  case _                                       => List(i)
            case _ => List(i)
      case other => List(other)

    /** The fixed text left and right of the value in what the sink gets, and the quote that the
      * value stands in. Each is missing where it cannot be told.
      */
    private def around(
      path: Path,
      carrier: Expression
    ): (Option[String], Option[String], Option[Char]) =
      val on = guards.tracked(path.elements)

      /** The piece with the step of the path that is nearest to the sink, else one that uses a name
        * of the value.
        */
      def valueIn(all: List[Expression]): Int =
        val open = all.zipWithIndex.filter((e, _) => fixedText(e).isEmpty)
        path.elements.init.reverseIterator
            .flatMap(n => open.collectFirst { case (e, i) if guards.inside(n, e) => i })
            .nextOption()
            .orElse(open.collectFirst {
                case (e, i) if methodOf(e).flatMap(on.get).exists(_.uses(e)) => i
            })
            .getOrElse(-1)
      val formatted = carrier match
        case c: Call if c.name == "<operator>.modulo" =>
            argument(c, 1).map(_ -> c.argument.l.drop(1))
        case c: Call if c.name == "format" && !guards.isOperator(c) =>
            argument(c, 0).map(_ -> c.argument.l.filter(_.argumentIndex > 0))
        case _ => None
      formatted.flatMap((template, values) => fixedText(template).map(_ -> values)) match
        case Some(text, values) =>
            val at     = valueIn(values)
            val places = Placeholder.findAllMatchIn(text).toList
            places.lift(at.max(0)).filter(_ => at >= 0 || places.sizeIs == 1).fold(
              (None, None, None)
            ) { p =>
              val before = text.take(p.start)
              (Some(before), Some(text.drop(p.end)), openQuote(before))
            }
        case None =>
            val all = pieces(carrier, 0)
            val at  = valueIn(all)
            if at < 0 || all.sizeIs < 2 then (None, None, None)
            else
              val left    = all.take(at)
              val before  = left.reverse.map(fixedText).takeWhile(_.isDefined).flatten.reverse
              val after   = all.drop(at + 1).map(fixedText).takeWhile(_.isDefined).flatten
              val written = left.flatMap(fixedText).mkString
              (
                Option.when(before.nonEmpty)(before.mkString),
                Option.when(after.nonEmpty)(after.mkString),
                openQuote(written)
              )
      end match
    end around

    /** The quote that is still open at the end of a text. */
    private def openQuote(text: String): Option[Char] =
      var open: Option[Char] = None
      var i                  = 0
      while i < text.length do
        val c = text.charAt(i)
        if c == '\\' then i += 1
        else if open.contains(c) then open = None
        else if open.isEmpty && (c == '\'' || c == '"' || c == '`') then open = Some(c)
        i += 1
      open
  end Writer
end TraceHandler
