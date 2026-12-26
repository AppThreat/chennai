package io.appthreat.chennai.engine.handlers

import io.appthreat.chennai.engine.EngineContexts
import io.appthreat.dataflowengineoss.language.*
import io.appthreat.dataflowengineoss.queryengine.EngineContext
import io.circe.{HCursor, Json}
import io.shiftleft.codepropertygraph.Cpg
import io.shiftleft.codepropertygraph.generated.nodes.*
import io.shiftleft.semanticcpg.language.{ICallResolver, NoResolve, *}

import overflowdb.Node
import overflowdb.algorithm.{PageRank, StronglyConnectedComponents, TopologicalSort}

import java.util.regex.Pattern
import scala.collection.mutable
import scala.util.Try
import scala.jdk.CollectionConverters.*

/** Exposes overflowdb2 graph algorithms as engine commands so the agent can do structural reasoning
  * over the call graph — ranking hot methods, finding cyclic dependencies, ordering topologically,
  * finding the functions that every call chain passes, and finding shortest call chains.
  *
  * Each algorithm returns a compact JSON table (same shape as [[QueryHandler]]) so the TUI and the
  * agent loop can consume it uniformly.
  */
object AlgoHandler:

  private val DefaultLimit = 50

  private val DefaultMaxDepth = 20

  /** The id of the root placed above the entry points. Graph node ids are never negative. */
  private val VirtualRoot = -1L

  private val NoCommonGate = "no single function is on every path"

  // ---------------------------------------------------------------------------
  // Public entry point
  // ---------------------------------------------------------------------------

  def algo(cpg: Cpg, args: HCursor): Either[String, Json] =
    val name = args.get[String]("name").toOption.map(_.trim).filter(_.nonEmpty)
    name match
      case Some("pagerank")      => computePageRank(cpg, args)
      case Some("scc")           => computeScc(cpg, args)
      case Some("toposort")      => computeTopoSort(cpg, args)
      case Some("dominators")    => computeDominators(cpg, args)
      case Some("shortest-path") => computeShortestPath(cpg, args)
      case Some("reachable-by")  => computeReachableBy(cpg, args)
      case Some(other)           => Left(s"unknown algorithm: $other")
      case None                  => Left("algo requires a 'name' argument")

  // ---------------------------------------------------------------------------
  // Helpers
  // ---------------------------------------------------------------------------

  /** The set of methods in the atom, optionally filtered by `scope` ("external" / "internal"). */
  private def methodNodes(cpg: Cpg, scope: Option[String]): Iterator[Method] =
      scope match
        case Some("external") => cpg.method.external
        case Some("internal") => cpg.method.internal
        case _                => cpg.method

  given ICallResolver = NoResolve

  /** The methods that a method calls, in a stable order. A function that is only passed on as a
    * callback has no call edge from the function that passes it, so it is not among them.
    */
  private def callees(method: Method): List[Method] =
      method.call.callee.l.distinct.sortBy(_.fullName)

  /** The methods whose full name matches `pattern`: the name itself or a regular expression for the
    * whole name. The signature after the name can be left out.
    */
  private def matching(cpg: Cpg, pattern: String): List[Method] =
    val regex                 = Try(Pattern.compile(pattern)).toOption
    def matches(name: String) = name == pattern || regex.exists(_.matcher(name).matches)
    def withoutSignature(name: String) =
      val at = name.lastIndexOf(':')
      if at > 0 && name.indexOf('(', at) > at then name.take(at) else name
    cpg.method.l
        .filter(m => matches(m.fullName) || matches(withoutSignature(m.fullName)))
        .sortBy(_.fullName)

  private def counted(n: Int, noun: String): String = if n == 1 then s"1 $noun" else s"$n ${noun}s"

  private def fileOf(method: Method): String =
      Try(method.file.name.headOption.getOrElse("")).getOrElse("")

  /** Successor function: for a Method node, return its callee Method nodes (the methods it calls).
    */
  private val calleeSuccessor: java.util.function.Function[Node, java.util.Iterator[Node]] =
      (m: Node) =>
          m match
            case method: Method =>
                method.call.callee.map(_.asInstanceOf[Node]).iterator.asJava
            case _ => java.util.Collections.emptyIterator()

  /** Build a JSON column/rows table from algorithm output. */
  private def algoTable(
    title: String,
    columns: Seq[String],
    rows: Seq[Seq[Json]],
    total: Option[Int] = None
  ): Json =
      Json.obj(
        "title"   -> Json.fromString(title),
        "columns" -> Json.arr(columns.map(Json.fromString)*),
        "rows"    -> Json.arr(rows.map(row => Json.arr(row*))*),
        "total"   -> Json.fromInt(total.getOrElse(rows.size)),
        "offset"  -> Json.fromInt(0)
      )

  private def cell(v: String, kind: String = "text"): Json =
      Json.obj("v" -> Json.fromString(v), "k" -> Json.fromString(kind))

  private def cellNum(n: Long): Json =
      Json.obj("v" -> Json.fromString(n.toString), "k" -> Json.fromString("num"))

  private def cellNumD(d: Double): Json =
      Json.obj("v" -> Json.fromString(f"$d%.4f"), "k" -> Json.fromString("num"))

  // ---------------------------------------------------------------------------
  // PageRank — "what are the central / hottest methods?"
  // ---------------------------------------------------------------------------

  private def computePageRank(cpg: Cpg, args: HCursor): Either[String, Json] =
    val scope = args.get[String]("scope").toOption
    val limit = args.get[Int]("limit").getOrElse(DefaultLimit)
    val nodes = methodNodes(cpg, scope).toList
    if nodes.isEmpty then return Left("no methods found in the specified scope")

    val rawRanks: java.util.Map[java.lang.Long, java.lang.Double] =
        PageRank.compute(nodes.asJava, calleeSuccessor)
    val ranks: Iterable[(Long, Double)] =
        rawRanks.asScala.map { case (k, v) => (k.toLong, v.toDouble) }

    val sorted = ranks.toSeq.sortBy(-_._2).take(limit)
    val rows = sorted.map { case (id, score) =>
        val m = nodes.find(_.id() == id)
        Seq(
          cell(m.map(_.name).getOrElse(s"node#$id"), "name"),
          cell(m.map(_.fullName).getOrElse(""), "code"),
          cell(m.flatMap(n => Try(n.file.name.headOption).toOption.flatten).getOrElse(""), "path"),
          cellNumD(score)
        )
    }

    Right(algoTable(
      s"PageRank (top $limit)",
      Seq("Method", "Full Name", "File", "Score"),
      rows
    ))
  end computePageRank

  // ---------------------------------------------------------------------------
  // Strongly Connected Components — "recursive / cyclic call clusters"
  // ---------------------------------------------------------------------------

  private def computeScc(cpg: Cpg, args: HCursor): Either[String, Json] =
    val scope = args.get[String]("scope").toOption
    val nodes = methodNodes(cpg, scope).toList
    if nodes.isEmpty then return Left("no methods found in the specified scope")

    val components: List[java.util.Set[Node]] =
        StronglyConnectedComponents.compute(nodes.asJava, calleeSuccessor).asScala.toList

    val nonTrivial = components.filter(_.size >= 2).sortBy(-_.size)
    val rows = nonTrivial.flatMap { comp =>
      val members = comp.asScala.toSeq.sortBy {
          case m: Method => m.name
          case n         => n.id().toString
      }
      // First row: size header.
      val sizeRow = Seq(
        cell(s"--- SCC (${comp.size} methods) ---", "name"),
        cell("", "text"),
        cell("", "text"),
        cellNum(comp.size)
      )
      val memberRows = members.map {
          case m: Method =>
              Seq(
                cell(m.name, "name"),
                cell(m.fullName, "code"),
                cell(Try(m.file.name.headOption.getOrElse("")).getOrElse(""), "path"),
                cell("", "text")
              )
          case n =>
              Seq(
                cell(n.id().toString, "num"),
                cell("", "text"),
                cell("", "text"),
                cell("", "text")
              )
      }
      sizeRow +: memberRows
    }

    val total = components.count(_.size >= 2)
    Right(algoTable(
      s"Strongly Connected Components ($total cycles)",
      Seq("Method", "Full Name", "File", "Size"),
      rows
    ))
  end computeScc

  // ---------------------------------------------------------------------------
  // Topological Sort — "build ordering"
  // ---------------------------------------------------------------------------

  private def computeTopoSort(cpg: Cpg, args: HCursor): Either[String, Json] =
    val scope = args.get[String]("scope").toOption
    val limit = args.get[Int]("limit").getOrElse(DefaultLimit)
    val nodes = methodNodes(cpg, scope).toList
    if nodes.isEmpty then return Left("no methods found in the specified scope")

    Try {
        val sorted: java.util.List[Node] = TopologicalSort.sort(nodes.asJava, calleeSuccessor)
        val rows = sorted.asScala.take(limit).zipWithIndex.toSeq.map { case (m, idx) =>
            m match
              case method: Method =>
                  Seq(
                    cellNum((idx + 1).toLong),
                    cell(method.name, "name"),
                    cell(method.fullName, "code"),
                    cell(Try(method.file.name.headOption.getOrElse("")).getOrElse(""), "path")
                  )
              case n =>
                  Seq(
                    cellNum((idx + 1).toLong),
                    cell(n.id().toString, "num"),
                    cell("", "text"),
                    cell("", "text")
                  )
        }
        Right(algoTable(
          s"Topological Sort (showing ${rows.size} of ${sorted.size})",
          Seq("#", "Method", "Full Name", "File"),
          rows
        ))
    }.toEither.left.map { ex =>
        if ex.getMessage != null && ex.getMessage.contains("cycle") then
          "call graph contains a cycle; topological sort is not possible. Use the 'scc' algorithm to find cycles."
        else
          s"topological sort failed: ${ex.getMessage}"
    }.flatten
  end computeTopoSort

  // ---------------------------------------------------------------------------
  // Dominators — "which functions must every call chain from an entry point pass?"
  // ---------------------------------------------------------------------------

  /** The dominator tree of the call graph below `entries`, with a virtual root above them.
    * `methods` holds what the entry points reach and `parent` the immediate dominator of each.
    */
  private final case class Dominators(
    methods: collection.Map[Long, Method],
    parent: collection.Map[Long, Long]
  ):
    /** The functions on every call chain to the method, the one nearest to the entry point first.
      */
    def of(id: Long): List[Method] =
        Iterator.iterate(parent(id))(parent).takeWhile(_ != VirtualRoot).map(methods).toList.reverse

  /** Iterative dominator computation (Cooper, Harvey and Kennedy). */
  private def dominatorsBelow(entries: List[Method]): Dominators =
    val methods = mutable.LinkedHashMap.from(entries.map(m => m.id() -> m))
    val next    = mutable.LongMap[List[Long]](VirtualRoot -> methods.keys.toList)
    val queue   = mutable.Queue.from(methods.values)
    while queue.nonEmpty do
      val method = queue.dequeue()
      val called = callees(method)
      next(method.id()) = called.map(_.id())
      called.foreach { callee =>
          if !methods.contains(callee.id()) then
            methods(callee.id()) = callee
            queue.enqueue(callee)
      }

    // Depth first without recursion, as call chains can be deeper than the stack.
    val postOrder = mutable.ArrayBuffer.empty[Long]
    val seen      = mutable.Set(VirtualRoot)
    val stack     = mutable.Stack(VirtualRoot -> next(VirtualRoot).iterator)
    while stack.nonEmpty do
      val (id, rest) = stack.top
      rest.find(seen.add) match
        case Some(child) => stack.push(child -> next(child).iterator)
        case None =>
            stack.pop()
            postOrder += id

    val number = mutable.LongMap.from(postOrder.iterator.zipWithIndex)
    val preds  = mutable.LongMap.empty[List[Long]]
    next.foreach { (from, to) => to.foreach(id => preds(id) = from :: preds.getOrElse(id, Nil)) }
    val parent = mutable.LongMap[Long](VirtualRoot -> VirtualRoot)
    @annotation.tailrec
    def common(a: Long, b: Long): Long =
        if a == b then a
        else if number(a) < number(b) then common(parent(a), b)
        else common(a, parent(b))
    val order   = postOrder.reverseIterator.filterNot(_ == VirtualRoot).toList
    var changed = true
    while changed do
      changed = false
      order.foreach { id =>
        val found = preds(id).filter(parent.contains).reduce(common)
        if !parent.get(id).contains(found) then
          parent(id) = found
          changed = true
      }
    Dominators(methods, parent)
  end dominatorsBelow

  private def computeDominators(cpg: Cpg, args: HCursor): Either[String, Json] =
    val from  = args.get[String]("from").toOption.map(_.trim).filter(_.nonEmpty)
    val to    = args.get[String]("to").toOption.map(_.trim).filter(_.nonEmpty)
    val limit = args.get[Int]("limit").getOrElse(DefaultLimit)

    val entries = from match
      case Some(pattern) =>
          Some(matching(cpg, pattern)).filter(_.nonEmpty)
              .toRight(s"source method not found: $pattern")
      case None =>
          Some(cpg.method.internal.filter(QueryHandler.isEntry).l.sortBy(_.fullName))
              .filter(_.nonEmpty)
              .toRight(
                "the atom has no entry points (no method tagged framework-input or " +
                    "framework-route, and no top-level code). Name the methods to start from with 'from'."
              )

    entries.flatMap { roots =>
      val tree    = dominatorsBelow(roots)
      val rootIds = roots.map(_.id()).toSet
      val unseen  = cpg.method.internal.filterNot(m => tree.methods.contains(m.id())).size
      // With 'from', the tree starts at the named methods and not at the entry points.
      val kind = if from.isDefined then "start method" else "entry point"
      val scopeNote =
          s"from ${counted(roots.size, kind)}; internal methods left out as no $kind " +
              s"reaches them: $unseen"
      to match
        case Some(pattern) =>
            Some(matching(cpg, pattern)).filter(_.nonEmpty)
                .toRight(s"target method not found: $pattern")
                .map(targets =>
                    dominatorChains(tree, rootIds, kind, targets, pattern, scopeNote, limit)
                )
        case None => Right(dominatorList(tree, rootIds, kind, scopeNote, limit))
    }
  end computeDominators

  /** For each target, the functions that every call chain to it passes. */
  private def dominatorChains(
    tree: Dominators,
    rootIds: Set[Long],
    kind: String,
    targets: List[Method],
    pattern: String,
    scopeNote: String,
    limit: Int
  ): Json =
    val rows = targets.flatMap { target =>
      def note(text: String) =
          List(Seq(cell(target.fullName, "code"), cell(""), cell(text), cell(""), cell("")))
      if !tree.methods.contains(target.id()) then note(s"no $kind reaches it")
      else
        tree.of(target.id()) match
          case Nil if rootIds(target.id()) => note(s"$NoCommonGate (it is one of the ${kind}s)")
          case Nil                         => note(NoCommonGate)
          case chain =>
              chain.zipWithIndex.map { (m, index) =>
                  Seq(
                    cell(target.fullName, "code"),
                    cellNum((index + 1).toLong),
                    cell(m.name, "name"),
                    cell(m.fullName, "code"),
                    cell(fileOf(m), "path")
                  )
              }
    }
    algoTable(
      s"Dominators of $pattern ($scopeNote)",
      Seq("Target", "#", "Dominator", "Full Name", "File"),
      rows.take(limit),
      Some(rows.size)
    )
  end dominatorChains

  /** The immediate dominator of every method that the entry points reach. */
  private def dominatorList(
    tree: Dominators,
    rootIds: Set[Long],
    kind: String,
    scopeNote: String,
    limit: Int
  ): Json =
    // Operators of the language are not functions that a reader can gate on or look up.
    val listed = tree.methods.values.filterNot(_.name.startsWith("<operator>")).toList
    // Methods with a gate first, and the code of the project before that of libraries.
    val sorted =
        listed.sortBy(m => (tree.parent(m.id()) == VirtualRoot, m.isExternal, m.fullName))
    val rows = sorted.take(limit).map { m =>
      val dominator = tree.parent(m.id()) match
        case VirtualRoot if rootIds(m.id()) => s"$NoCommonGate ($kind)"
        case VirtualRoot                    => NoCommonGate
        case id                             => tree.methods(id).fullName
      Seq(
        cell(m.name, "name"),
        cell(m.fullName, "code"),
        cell(dominator, "code"),
        cell(fileOf(m), "path")
      )
    }
    algoTable(
      s"Dominators ($scopeNote)",
      Seq("Method", "Full Name", "Immediate Dominator", "File"),
      rows,
      Some(sorted.size)
    )
  end dominatorList

  // ---------------------------------------------------------------------------
  // Shortest Path — "is X reachable from Y, and how?"
  // ---------------------------------------------------------------------------

  /** A shortest chain of at least one call from any of the sources to any of the targets, found
    * breadth first.
    */
  private def callChain(sources: List[Method], targets: Set[Long]): Option[List[Method]] =
    val caller = mutable.LongMap.empty[Method]
    val seen   = mutable.Set.from(sources.map(_.id()))
    val queue  = mutable.Queue.from(sources)
    def chainTo(last: Method): List[Method] =
        Iterator.iterate(Option(last))(_.flatMap(m => caller.get(m.id())))
            .takeWhile(_.isDefined).flatten.toList.reverse
    var found = Option.empty[List[Method]]
    while found.isEmpty && queue.nonEmpty do
      val method = queue.dequeue()
      val called = callees(method)
      called.find(c => targets(c.id())) match
        case Some(target) => found = Some(chainTo(method) :+ target)
        case None => called.foreach { callee =>
                if seen.add(callee.id()) then
                  caller(callee.id()) = method
                  queue.enqueue(callee)
            }
    found
  end callChain

  private def computeShortestPath(cpg: Cpg, args: HCursor): Either[String, Json] =
    val from     = args.get[String]("from").toOption.map(_.trim).filter(_.nonEmpty)
    val to       = args.get[String]("to").toOption.map(_.trim).filter(_.nonEmpty)
    val maxDepth = args.get[Int]("maxDepth").getOrElse(DefaultMaxDepth)

    (from, to) match
      case (Some(srcName), Some(snkName)) =>
          val sources = matching(cpg, srcName)
          val targets = matching(cpg, snkName)

          if sources.isEmpty then return Left(s"source method not found: $srcName")
          if targets.isEmpty then return Left(s"sink method not found: $snkName")

          val matched =
              if sources.size == 1 && targets.size == 1 then ""
              else s"; 'from' matched ${sources.size} methods and 'to' ${targets.size}"
          def none(reason: String) = algoTable(
            s"Shortest Path: $srcName → $snkName ($reason$matched)",
            Seq("Result"),
            Seq(Seq(cell(reason)))
          )

          Right(callChain(sources, targets.map(_.id()).toSet) match
            case None => none("no call chain exists")
            case Some(chain) if chain.size - 1 > maxDepth =>
                none(
                  s"no call chain within the depth limit of ${counted(maxDepth, "call")}; " +
                      s"the shortest one has ${chain.size - 1}, raise maxDepth to see it"
                )
            case Some(chain) =>
                val rows = chain.zipWithIndex.map { (m, index) =>
                    Seq(
                      cellNum((index + 1).toLong),
                      cell(m.name, "name"),
                      cell(m.fullName, "code"),
                      cell(fileOf(m), "path")
                    )
                }
                algoTable(
                  s"Shortest Path: ${chain.head.fullName} → ${chain.last.fullName} " +
                      s"(${counted(chain.size - 1, "call")}$matched)",
                  Seq("#", "Method", "Full Name", "File"),
                  rows
                )
          )
      case _ => Left("shortest-path requires 'from' and 'to' method full names")
    end match
  end computeShortestPath

  // ---------------------------------------------------------------------------
  // Reachable-by (alias: tag-based reachability via dataflowengineoss)
  // ---------------------------------------------------------------------------

  private def computeReachableBy(cpg: Cpg, args: HCursor): Either[String, Json] =
    val sourceTag = args.get[String]("sourceTag").toOption
    val sinkTag   = args.get[String]("sinkTag").toOption
    val limit     = args.get[Int]("limit").getOrElse(DefaultLimit)

    given EngineContext = EngineContexts.forGraph(cpg)

    val (sources, sinks) = (sourceTag, sinkTag) match
      case (Some(src), Some(snk)) =>
          (
            cpg.tag.name(src).parameter ++ cpg.tag.name(src).identifier ++ cpg.tag.name(src).call,
            cpg.tag.name(snk).call ++ cpg.tag.name(snk).identifier ++ cpg.tag.name(snk).parameter
          )
      case (Some(src), None) =>
          (
            cpg.tag.name(src).parameter ++ cpg.tag.name(src).identifier ++ cpg.tag.name(src).call,
            cpg.call.where(_.tag.name(".*")).iterator
          )
      case (None, Some(snk)) =>
          (
            cpg.parameter ++ cpg.identifier ++ cpg.call.where(_.tag.name(".*")).iterator,
            cpg.tag.name(snk).call ++ cpg.tag.name(snk).identifier
          )
      case (None, None) =>
          return Left("reachable-by requires at least one of 'sourceTag' or 'sinkTag'")

    val allSources = sources.l
    val allSinks   = sinks.l

    if allSources.isEmpty then
      return Left(s"no source nodes found for tag: ${sourceTag.getOrElse("(any)")}")
    if allSinks.isEmpty then
      return Left(s"no sink nodes found for tag: ${sinkTag.getOrElse("(any)")}")

    val paths = allSinks.reachableByFlows(allSources).toList.take(limit)

    if paths.isEmpty then
      Right(algoTable(
        s"Reachable-by: ${sourceTag.getOrElse("*")} → ${sinkTag.getOrElse("*")}",
        Seq("Source", "Sink", "Steps"),
        Seq(Seq(cell("no paths found", "text"), cell("", "text"), cell("", "text")))
      ))
    else
      val rows = paths.map { path =>
        val elems    = path.elements
        val srcLabel = elems.headOption.map(_.code).getOrElse("")
        val snkLabel = elems.lastOption.map(_.code).getOrElse("")
        Seq(
          cell(srcLabel, "code"),
          cell(snkLabel, "code"),
          cellNum(elems.size.toLong)
        )
      }
      Right(algoTable(
        s"Reachable-by: ${sourceTag.getOrElse("*")} → ${sinkTag.getOrElse("*")} (${paths.size} paths)",
        Seq("Source", "Sink", "Steps"),
        rows
      ))
    end if
  end computeReachableBy

end AlgoHandler
