package io.appthreat.chennai.engine.handlers

import io.appthreat.dataflowengineoss.language.Path
import io.shiftleft.codepropertygraph.generated.nodes.*
import io.shiftleft.semanticcpg.language.*

import scala.collection.mutable
import scala.util.Try

/** What happens to the value of one path, in the order in which the program does it: the checks on
  * it and the calls whose result carries it on. The checks are the guards of [[Guards]].
  *
  * These are facts and no verdicts. Make one for each request, with the [[Guards]] of the same one.
  */
final class PathStories(val guards: Guards):
  import guards.*

  /** The most changes and the most other steps of one path. */
  private val MaxEvents = 60

  /** A call whose result carries the value on, or another step of the path. `at` is the index of
    * the step of the path that it happens in.
    */
  final case class Event(node: CfgNode, at: Int, call: Option[Call], definition: Option[Method]):
    def isChange: Boolean  = call.isDefined
    def byProject: Boolean = isChange && definition.isDefined

  /** A check, with the index of the step of the path that it is a check of. */
  final case class Check(guard: Guard, read: Read, at: Int)

  /** One entry of the history of a value: a check, or an event. */
  final case class Entry(check: Option[Check], event: Option[Event], changesAfter: List[Int])

  /** The history of one path, from the source to the sink. */
  final case class Story(
    checks: List[Check],
    events: List[Event],
    elements: Vector[AstNode],
    /** Whether a limit cut the changes or steps off. */
    capped: Boolean
  ):
    /** The checks and events in the order of the program. */
    def ordered: List[Either[Check, Event]] =
      val before = checks.map(k => k -> events.indexWhere(after(this, _, k)))
      val slots = before.groupBy((_, i) => if i < 0 then events.size else i).view.mapValues(
        _.map(_._1).sortBy(k => (k.at, lineOf(k.read.root), columnOf(k.read.root)))
      )
      val out = mutable.ListBuffer.empty[Either[Check, Event]]
      for i <- 0 to events.size do
        slots.get(i).foreach(_.foreach(k => out += Left(k)))
        if i < events.size then out += Right(events(i))
      out.toList

    /** The changes of `all` that happen between a check and the sink. */
    def changesAfter(check: Check, all: List[Event]): List[Event] =
        all.filter(e => e.isChange && after(this, e, check))
  end Story

  private def columnOf(node: AstNode): Int = node.columnNumber.map(_.toInt).getOrElse(0)

  /** Whether `call` happens after `check` in one method. */
  private def later(call: CfgNode, check: CfgNode): Boolean =
      if inside(call, check) then false
      else if dominatorsOf(check).contains(call) then false
      else if dominatorsOf(call).contains(check) then true
      else
        val (a, b) = (lineOf(call), lineOf(check))
        a > b || a == b && columnOf(call) > columnOf(check)

  private def after(story: Story, event: Event, check: Check): Boolean =
      // A check of what a constructor made comes after all that went into it.
      if check.guard.kind == "after" then false
      else
        val root    = check.read.root
        val checkIn = methodOf(root)
        val node    = event.call.getOrElse(event.node)
        if methodOf(node) == checkIn then later(node, root)
        else
          // What another function does reaches the one of the check with the step after it there,
          // which is the call that returns the value, or the entry of the function.
          story.elements.drop(event.at + 1).collectFirst {
              case c: CfgNode if methodOf(c) == checkIn => c
          } match
            case Some(_: MethodParameterIn) => false
            case Some(there)                => later(there, root)
            case None                       => event.at > check.at

  private def isCallOfCode(c: Call): Boolean =
      (!isOperator(c) || c.name == "<operator>.cast") && c.name.nonEmpty && c.name != "import" &&
          !c.name.startsWith("__ecma.")

  /** A call that stands alone as a statement, so its result goes nowhere. */
  private def isStatement(c: Call): Boolean =
      parent(c).exists {
          case b: Block => parent(b).exists {
                  case _: Method | _: ControlStructure => true
                  case _                               => false
              }
          case _ => false
      }

  private def definitionOf(c: Call): Option[Method] =
      if isOperator(c) then None else calleesOf(c).find(!_.isExternal)

  /** The functions of the project that the calls of a check run, and those that these run. */
  private def checkedBy(checks: List[Check]): Set[Method] =
    var all   = checks.flatMap(_.read.calls.map(_._1)).flatMap(definitionOf).toSet
    var more  = all
    var round = 0
    while more.nonEmpty && round < 3 do
      more = more.flatMap(_.ast.isCall.l.filterNot(isOperator).flatMap(definitionOf)) -- all
      all ++= more
      round += 1
    all

  def of(path: Path): Story =
    val elements = path.elements.toVector
    val sink     = elements.lastOption.collect { case c: Call => c }
    val on       = tracked(path.elements)
    // `req.body` on the path does not make `req.body.password` the value, when the path is about
    // `req.body.email`.
    val whole = on.map((method, value) =>
        method -> value.copy(codes =
            value.codes.filterNot(c =>
                value.codes.exists(o => o.startsWith(c + ".") || o.startsWith(c + "["))
            )
        )
    )
    def carries(call: Call): Boolean = methodOf(call).flatMap(whole.get).exists(_.uses(call))

    // A function that is handed to the sink runs after the sink was called.
    val detour: Set[Method] = sink.toList.flatMap(_.argument.l).collect { case r: MethodRef =>
        r
    }.flatMap(r => Try(r.referencedMethod).toOption).toSet

    val source = elements.headOption
    def fromSource(c: Call): Boolean =
        source.exists(s => s == c || s.isInstanceOf[Call] && inside(c, s))

    val found = mutable.LinkedHashMap.empty[Call, (Int, Int)]
    var rank  = 0

    /** The calls below `node` that the value goes through, the inner ones first. */
    def nested(node: AstNode, at: Int, depth: Int): Unit =
      if depth < 60 then node.astChildren.l.foreach(nested(_, at, depth + 1))
      node match
        case c: Call
            if isCallOfCode(c) && !sink.contains(c) && !fromSource(c) && carries(c) &&
                // A call into the function of the sink hands the value in; its result does not.
                !definitionOf(c).exists(m => sink.flatMap(methodOf).contains(m)) &&
                !isInCondition(c) && !isStatement(c) && !methodOf(c).exists(detour.contains) =>
            rank += 1
            found.getOrElseUpdate(c, (at, rank))
        case _ =>

    val carriers = sink.toList.flatMap { s =>
      val entered = FlowHandler.sinkArgument(path)
      s.argument.l.filter(a =>
          entered.fold(a.argumentIndex > 0)((at, name) =>
              if name.isDefined then a.argumentName == name else a.argumentIndex == at
          )
      )
    }
    val last = elements.size - 1
    elements.zipWithIndex.foreach {
        case (c: CfgNode, i)
            if i > 0 && i < last && !c.isInstanceOf[MethodRef] && !c.isInstanceOf[Method] =>
            nested(c, i, 0)
        case _ =>
    }
    carriers.foreach(nested(_, last, 0))

    val read = guards.checksOf(path)
    def indexOf(node: CfgNode): Int =
      val i = elements.indexOf(node)
      if i >= 0 then i else last
    val checks = read.map((g, r, at) => Check(g, r, indexOf(at)))

    // A call of a condition is part of that check, and what it runs changes nothing.
    val conditions = checks.filterNot(k => k.guard.kind == "before" || k.guard.kind == "statement")
        .map(_.read.root)
    val inChecked = checkedBy(checks)
    val outside   = found.toList.filterNot((c, _) => conditions.exists(inside(c, _)))
    val byProject = outside.map(_._1).flatMap(definitionOf).toSet
    val kept = outside.filterNot((c, _) =>
        methodOf(c).exists(m => inChecked.contains(m) && !byProject.contains(m))
    )
    val changeCalls = kept.map(_._1).toSet
    val changes = kept.sortBy((_, at) => at)
        .map((c, at) => (at, Event(c, at._1, Some(c), definitionOf(c))))

    // The other steps of the path.
    val others = elements.zipWithIndex.collect {
        case (n: CfgNode, i)
            if i > 0 && i < last && !n.isInstanceOf[MethodReturn] && !n.isInstanceOf[Block] &&
                !changeCalls.exists(_ == n) && !methodOf(n).exists(detour.contains) =>
            ((i, Int.MaxValue), Event(n, i, None, None))
    }.filterNot((_, e) =>
        e.node match
          case i: Identifier => isTemporary(i.name)
          case _             => false
    )

    // A check that is one of the changes, such as a call that happens on every way, is the change.
    val checked = checks.filterNot(k =>
        (k.guard.kind == "before" || k.guard.kind == "statement") &&
            (k.read.root match
              case c: Call => changeCalls.contains(c)
              case _       => false
            )
    )
    val events = (changes.take(MaxEvents) ++ others.take(MaxEvents)).sortBy(_._1).map(_._2)
    Story(checked, events, elements, changes.sizeIs > MaxEvents || others.sizeIs > MaxEvents)
  end of

  /** Whether a step of a path is part of a check: inside its condition or call, or in a function of
    * the project that the check or a change runs.
    */
  def partOfCheck(story: Story): AstNode => Boolean =
    val roots = story.checks.map(_.read.root)
    val run   = checkedBy(story.checks) ++ story.events.filter(_.byProject).flatMap(_.definition)
    val calls = story.events.filter(_.byProject).flatMap(_.call)
    node =>
        roots.exists(r => r == node || inside(node, r)) || calls.exists(_ == node) || (node match
          case c: CfgNode => methodOf(c).exists(run.contains)
          case _          => false
        )
end PathStories
