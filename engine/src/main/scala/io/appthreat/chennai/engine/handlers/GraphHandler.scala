package io.appthreat.chennai.engine.handlers

import io.circe.Json
import io.shiftleft.codepropertygraph.Cpg
import io.shiftleft.codepropertygraph.generated.nodes.{Method, StoredNode}
import io.shiftleft.semanticcpg.Overlays
import io.shiftleft.semanticcpg.language.*

import scala.collection.mutable
import scala.jdk.CollectionConverters.*
import scala.util.Try

/** The nodes of a result and the edges among them in the atom, for an export as a graph.
  *
  * The nodes are those of a structured query, or those that the JSON of an evaluated expression
  * names with `_label` and `id`. The edges are the atom's own, with their labels as kinds. Methods
  * have no edge to each other in the atom, so `CALLS` is added where one of them contains a call of
  * another.
  */
object GraphHandler:

  private given NodeExtensionFinder = DefaultNodeExtensionFinder
  private given ICallResolver       = NoResolve

  val DefaultLimit = 5000

  /** The most edges for each node that is asked for. */
  private val EdgesPerNode = 20

  private val NotNodes =
      "the result of this expression is not nodes of the code graph, so it has no graph"

  /** The nodes that a structured query lists, or why its rows are no nodes. */
  def nodesOf(
    cpg: Cpg,
    kind: String,
    pattern: Option[String]
  ): Either[String, Iterator[StoredNode]] =
    val pat = pattern.getOrElse(".*")
    kind match
      case "files"           => Right(cpg.file.whereNot(_.name("<unknown>")).iterator)
      case "methods"         => Right(cpg.method.iterator)
      case "externalMethods" => Right(cpg.method.external.iterator)
      case "internalMethods" => Right(cpg.method.internal.iterator)
      case "calls"           => Right(cpg.call.iterator)
      case "namedCalls"      => Right(cpg.call.name(pat).iterator)
      case "namespaces"      => Right(cpg.namespace.iterator)
      case "annotations"     => Right(cpg.annotation.iterator)
      case "imports"         => Right(cpg.imports.iterator)
      case "literals"        => Right(cpg.literal.iterator)
      case "configFiles"     => Right(cpg.configFile.name(pat).iterator)
      case "tags" =>
          Right(cpg.tag.name(pat).iterator.flatMap(_._taggedByIn.iterator)
              .map(_.asInstanceOf[StoredNode]))
      case _ => Left(NotNodes)
  end nodesOf

  /** The nodes that the JSON of an evaluated expression names. */
  def nodesOf(cpg: Cpg, result: Json): Either[String, Iterator[StoredNode]] =
    val elements = result.asArray.getOrElse(Vector(result))
    val ids = elements.flatMap(e =>
        e.hcursor.get[String]("_label").toOption.flatMap(_ => e.hcursor.get[Long]("id").toOption)
    )
    // A list of nothing has an empty graph.
    if ids.size != elements.size then Left(NotNodes)
    else
      Right(ids.iterator.flatMap(id => Option(cpg.graph.node(id)).map(_.asInstanceOf[StoredNode])))

  /** `nodes`, at most `limit` of them, with the edges among them. */
  def graph(nodes: Iterator[StoredNode], limit: Int): Json =
    val most  = limit.max(0)
    val all   = nodes.distinctBy(_.id()).take(most + 1).toList
    val shown = all.take(most)
    val ids   = shown.map(_.id()).toSet

    val edges     = mutable.LinkedHashSet.empty[(Long, Long, String)]
    val mostEdges = most.max(1).toLong * EdgesPerNode
    var cut       = all.sizeIs > most
    def add(from: Long, to: Long, kind: String): Unit =
        if ids(to) then
          if edges.size < mostEdges then edges += ((from, to, kind))
          else if !edges((from, to, kind)) then cut = true

    shown.foreach { node =>
      node.outE.asScala.foreach(e => add(node.id(), e.inNode.id, e.label))
      node match
        case m: Method =>
            Try(m.call.callee.l).getOrElse(Nil).foreach(c => add(m.id(), c.id(), "CALLS"))
        case _ =>
    }

    Json.obj(
      "nodes" -> Json.arr(shown.map(nodeJson)*),
      "edges" -> Json.arr(edges.toList.map((from, to, kind) =>
          Json.obj(
            "from" -> Json.fromString(from.toString),
            "to"   -> Json.fromString(to.toString),
            "kind" -> Json.fromString(kind)
          )
      )*),
      "cut" -> Json.fromBoolean(cut)
    )
  end graph

  private def nodeJson(node: StoredNode): Json =
    val properties         = node.propertiesMap.asScala
    def text(name: String) = properties.get(name).map(_.toString).getOrElse("")
    val label = List(text("NAME"), text("CODE"), node.label).find(_.nonEmpty).getOrElse("")
    val file = Some(text("FILENAME")).filter(_.nonEmpty)
        .orElse(Try(node.file.name.headOption).toOption.flatten)
        .getOrElse("")
    val more = List("FULL_NAME", "METHOD_FULL_NAME", "CODE", "VALUE", "SIGNATURE")
        .map(name => name -> text(name))
        .collect {
            case (name, value) if value.nonEmpty && value != "<empty>" =>
                camel(name) -> Json.fromString(value)
        }
    Json.obj(
      "id"    -> Json.fromString(node.id().toString),
      "label" -> Json.fromString(label),
      "kind"  -> Json.fromString(node.label.toLowerCase),
      "file"  -> Json.fromString(file),
      "line"  -> Json.fromInt(text("LINE_NUMBER").toIntOption.getOrElse(0)),
      "more"  -> Json.obj(more*)
    )
  end nodeJson

  private def camel(name: String): String =
    val parts = name.toLowerCase.split('_')
    parts.head + parts.tail.map(_.capitalize).mkString
end GraphHandler
