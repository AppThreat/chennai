package io.appthreat.chennai.engine.handlers

import io.circe.Json
import io.shiftleft.codepropertygraph.Cpg
import io.shiftleft.codepropertygraph.generated.nodes.*
import io.shiftleft.semanticcpg.language.*

import scala.collection.mutable
import scala.util.Try

/** What the graph says about single calls: the fixed values and the named settings that they get,
  * also through variables and callers, the names that their data comes from and goes to, and the
  * calls that made the object they are called on.
  *
  * Like those of [[GuardHandler]], these are facts and no verdicts.
  */
object CallHandler:

  /** `calls` with `names`, and `limit` for the most calls that are answered. */
  def command(cpg: Cpg, args: io.circe.HCursor): Either[String, Json] =
      args.get[Set[String]]("names").left.map(_ => "calls requires 'names'").map { names =>
        val limit = args.get[Int]("limit").getOrElse(2000).max(0)
        val facts = CallFacts(cpg, Guards(cpg))
        val calls = cpg.call.filter(c => names(c.name)).take(limit + 1).l
        Json.obj(
          "calls"  -> Json.arr(calls.take(limit).flatMap(c => Try(facts.of(c)).toOption)*),
          "capped" -> Json.fromBoolean(calls.sizeIs > limit)
        )
      }

/** The facts about the calls of one graph. */
final class CallFacts(cpg: Cpg, guards: Guards):
  import guards.*

  /** The most steps that a value is followed back. */
  private val MaxDepth = 5

  /** The most expressions that are looked at for one call. A name in minified code can have
    * hundreds of definitions, and what is not looked at is not known.
    */
  private val MaxSteps = 400

  private var steps = 0

  private def isEnough(depth: Int): Boolean =
    steps += 1
    depth > MaxDepth || steps > MaxSteps

  /** The most entries of each list of one call. */
  private val MaxEntries = 40

  /** The fixed values that an expression can have. `complete` says that it can have no other. */
  private final case class Values(all: List[String], complete: Boolean):
    def ++(other: Values): Values =
        Values((all ++ other.all).distinct, complete && other.complete)

    def json: (Json, Json) =
        (Json.arr(all.take(MaxEntries).map(Json.fromString)*), Json.fromBoolean(complete))

  private val Unknown = Values(Nil, complete = false)

  private def union(all: List[Values]): Values =
      if all.isEmpty then Unknown else all.reduce(_ ++ _)

  private val Constants = Set("true", "false", "none", "null", "nil")

  private def lastName(name: String): String = name.substring(name.lastIndexOf('.') + 1)

  /** The definitions of each file by the last part of the name that they give a value. */
  private lazy val definitionsOfFile: Map[String, Map[String, List[Call]]] =
      cpg.method.isExternal(false).l.groupBy(fileOf).view.mapValues(
        _.flatMap(definitionsOf).groupMap((name, _) => lastName(name))(_._2)
            .view.mapValues(_.distinct).toMap
      ).toMap

  /** What a field such as `Vault.CIPHER` or `self.random` is given in its file. */
  private def fieldDefinitions(access: Call): List[Call] =
      argument(access, 2).toList.flatMap(field =>
          definitionsOfFile.getOrElse(fileOf(access), Map.empty)
              .getOrElse(lastName(field.code), Nil)
      )

  private val entriesOfMethod =
      mutable.Map.empty[Method, Map[String, List[(String, Expression)]]]

  /** The entries that a method gives the object `name` after it is made. */
  private def laterEntries(method: Method, name: String): List[(String, Expression)] =
      entriesOfMethod.getOrElseUpdate(
        method,
        definitionsOf(method).map(_._2).flatMap(entry)
            .groupMap((owner, _, _) => owner.code)((_, field, value) => field -> value)
      ).getOrElse(name, Nil)

  private val identifiersOfMethod = mutable.Map.empty[Method, Map[String, List[Identifier]]]

  private def identifiers(method: Method, name: String): List[Identifier] =
      identifiersOfMethod.getOrElseUpdate(method, method.ast.isIdentifier.l.groupBy(_.name))
          .getOrElse(name, Nil)

  private def definitions(e: Expression): List[Call] = e match
    case i: Identifier          => definitionsFor(i)
    case c: Call if isAccess(c) => fieldDefinitions(c)
    case _                      => Nil

  private def valueOf(definition: Call): Option[Expression] =
      if definition.name == "<operator>.assignment" then argument(definition, 2) else None

  /** The text of a call without its arguments. */
  private def callee(c: Call): String = c.code.takeWhile(_ != '(')

  // ------------------------------------------------------------------ values

  private def values(e: Expression, depth: Int = 0): Values =
      if isEnough(depth) then Unknown
      else
        e match
          case l: Literal => Values(List(unquote(l.code)), complete = true)
          case i: Identifier if Constants(i.name.toLowerCase) =>
              Values(List(i.name), complete = true)
          case m: MethodRef =>
              // `(host, session) -> true`
              val returned = cpg.method.fullNameExact(m.methodFullName).ast.isReturn
                  .flatMap(_.astChildren).l
              val always = returned.nonEmpty && returned.forall {
                  case x: Expression => x.code == "true"
                  case _             => false
              }
              if always then Values(List("=> true"), complete = true) else Unknown
          case _: Identifier | _: Call if isNamed(e) =>
              val made = definitions(e)
              val passed = e match
                case i: Identifier if methodOf(i).exists(_.parameter.name.l.contains(i.name)) =>
                    if made.nonEmpty then List(Unknown)
                    else
                      List(parameterArguments(i).fold(Unknown)(a =>
                          union(a.map(values(_, depth + 1)))
                      ))
                case _ => Nil
              val fixed = made.map(d => valueOf(d).fold(Unknown)(values(_, depth + 1)))
              if fixed.isEmpty && passed.isEmpty then Values(List(e.code), complete = false)
              else union(fixed ++ passed)
          case c: Call if c.name == "<operator>.conditional" =>
              union(c.argument.l.filter(_.argumentIndex > 1).map(values(_, depth + 1)))
          case c: Call if c.name == "<operator>.cast" =>
              argument(c, 2).fold(Unknown)(values(_, depth + 1))
          case c: Call if !isOperator(c) => Values(List(callee(c)), complete = false)
          case b: Block                  =>
              // `new Strategy()` is a block with a temporary object.
              val made = b.astChildren.l.collect {
                  case c: Call if !c.name.startsWith("<operator>.assignment") => callee(c)
              }
              Values(made, complete = false)
          case _ => Unknown

  private def isNamed(e: Expression): Boolean = e match
    case _: Identifier => true
    case c: Call       => isAccess(c)
    case _             => false

  // ------------------------------------------------------------------ settings

  private def key(e: Expression): String = e match
    case l: Literal => unquote(l.code)
    case other      => other.code

  /** `name` of `object.name = value`, or of `object["name"] = value`. */
  private def entry(assignment: Call): Option[(Expression, String, Expression)] =
      for
        target <- argument(assignment, 1).collect { case c: Call if isAccess(c) => c }
        owner  <- argument(target, 1)
        field  <- argument(target, 2)
        value  <- valueOf(assignment)
      yield (owner, key(field), value)

  /** The entries of an object, a dictionary or an array that is written out, and of what they hold.
    * A call in one of them is a call of its own, with its own settings.
    */
  private def entries(e: Expression, depth: Int): List[(String, Values)] =
      if isEnough(depth) then Nil
      else
        e match
          case b: Block =>
              b.astChildren.l.collect { case c: Call => c }.flatMap(entry).flatMap {
                  (_, name, value) => (name -> values(value)) :: entries(value, depth + 1)
              }
          case i: Identifier =>
              val later = methodOf(i).toList.flatMap(laterEntries(_, i.name))
                  .map((name, value) => name -> values(value))
              later ++ definitionsFor(i).flatMap(valueOf).flatMap(entries(_, depth + 1))
          case _ => Nil

  private def settings(call: Call): List[(String, Values)] =
    val all = call.argument.l.filter(_.argumentIndex != 0).flatMap { a =>
        a.argumentName.map(_ -> values(a)).toList ++ entries(a, 0)
    }
    all.groupBy(_._1).toList.sortBy(_._1).map((name, found) => name -> union(found.map(_._2)))

  // ------------------------------------------------------------------ names

  /** The names that data has on its way here. A call hands on what it is called on, or its only
    * argument, so `password.encode()` and `trim($password)` are still the password.
    */
  private def from(e: AstNode, depth: Int, seen: mutable.LinkedHashSet[String]): Unit =
      if !isEnough(depth) && seen.size < MaxEntries then
        e match
          case i: Identifier =>
              val isNew = isTemporary(i.name) || seen.add(i.name)
              if isNew then definitionsFor(i).flatMap(valueOf).foreach(from(_, depth + 1, seen))
          case c: Call if isAccess(c) =>
              argument(c, 2).foreach(field => seen += key(field))
          case c: Call if isOperator(c) => c.argument.l.foreach(from(_, depth + 1, seen))
          case c: Call =>
              seen += c.name
              val others = c.argument.l.filter(_.argumentIndex != 0)
              others.foreach { case l: Literal => seen += unquote(l.code).take(80); case _ => }
              if others.isEmpty then argument(c, 0).foreach(from(_, depth + 1, seen))
              else if others.sizeIs == 1 then from(others.head, depth + 1, seen)
          case b: Block => b.astChildren.l.lastOption.foreach(from(_, depth + 1, seen))
          case _        =>

  /** The names that get the result, the calls that it is passed to, and whether the method returns
    * it.
    */
  private def into(call: Call): (List[String], List[String], Boolean) =
    val names      = mutable.LinkedHashSet.empty[String]
    val calls      = mutable.LinkedHashSet.empty[String]
    var isReturned = false
    def climb(start: Expression): Unit =
        Iterator.iterate[(AstNode, Option[AstNode])]((start, parent(start)))((_, up) =>
            (up.get, up.flatMap(parent))
        ).takeWhile((_, up) => up.exists(!_.isInstanceOf[Method])).take(100).foreach {
            case (child: Expression, Some(up)) =>
                child.argumentName.foreach(names += _)
                up match
                  case c: Call if c.name.matches("<operator>\\.assignment.*") =>
                      if !argument(c, 1).contains(child) then
                        argument(c, 1).foreach {
                            case i: Identifier => if !isTemporary(i.name) then names += i.name
                            case a: Call if isAccess(a) =>
                                argument(a, 2).foreach(f => names += key(f))
                            case _ =>
                        }
                  case c: Call if !isOperator(c) =>
                      calls += c.name
                      c.argument.l.foreach {
                          case l: Literal => calls += unquote(l.code).take(80); case _ =>
                      }
                      calleesOf(c).filterNot(_.isExternal).flatMap(_.parameter.l)
                          .filter(_.index == child.argumentIndex).foreach(names += _.name)
                  case _: Return => isReturned = true
                  case _         =>
            case _ =>
        }
    climb(call)
    // The statements that use the variable with the result.
    val own = names.toSet
    methodOf(call).toList.flatMap(m => own.toList.flatMap(identifiers(m, _))).filter(i =>
        lineOf(i) >= lineOf(call) && !inside(call, statement(i))
    ).take(MaxEntries).foreach(climb)
    (names.toList, calls.toList, isReturned)
  end into

  private def statement(node: AstNode): AstNode =
      Iterator.iterate(Option(node))(_.flatMap(parent).filter {
          case _: Block | _: Method | _: ControlStructure => false
          case _                                          => true
      }).takeWhile(_.isDefined).take(100).toList.flatten.last

  // ------------------------------------------------------------------ the object of the call

  /** The calls that made the object of a call, such as `createHash("md5")` for `h.update(x)`. */
  private def madeBy(e: Expression, depth: Int = 0): List[Json] =
      if isEnough(depth) then Nil
      else
        e match
          case c: Call if c.name == "<operator>.alloc" => List(made(c, Nil))
          case c: Call if !isOperator(c) =>
              made(c, c.argument.l.filter(_.argumentIndex > 0).flatMap(values(_).all)) ::
                  argument(c, 0).toList.flatMap(madeBy(_, depth + 1))
          case c: Call if c.name.startsWith("<operator>.assignment") =>
              valueOf(c).toList.flatMap(madeBy(_, depth + 1))
          case b: Block =>
              b.astChildren.l.collect { case c: Call => c }.flatMap(madeBy(_, depth + 1))
          case other => definitions(other).flatMap(valueOf).flatMap(madeBy(_, depth + 1))

  private def made(c: Call, arguments: List[String]): Json = Json.obj(
    "name"      -> Json.fromString(if isOperator(c) then c.code.take(200) else c.name),
    "type"      -> Json.fromString(c.methodFullName),
    "arguments" -> Json.arr(arguments.take(MaxEntries).map(Json.fromString)*)
  )

  // ------------------------------------------------------------------ one call

  def of(call: Call): Json =
    steps = 0
    val receiver = argument(call, 0)
    val passed   = call.argument.l.filter(_.argumentIndex != 0)
    val source   = mutable.LinkedHashSet.empty[String]
    passed.foreach(from(_, 0, source))
    val (names, calls, isReturned) = into(call)
    def strings(all: Iterable[String]) =
        Json.arr(all.filter(_.nonEmpty).take(MaxEntries).map(Json.fromString).toSeq*)
    Json.obj(
      "name" -> Json.fromString(call.name),
      "type" -> Json.fromString(call.methodFullName),
      // JavaScript has the class of `new https.Agent()` before the arguments.
      "receiver" -> Json.fromString(
        (if isOperator(call) then call.astChildren.l.headOption.map(_.code)
         else receiver.map(_.code)).getOrElse("").take(200)
      ),
      "code" -> Json.fromString(short(call.code)),
      "file" -> Json.fromString(fileOf(call)),
      "line" -> Json.fromInt(lineOf(call)),
      "arguments" -> Json.arr(passed.filter(_.argumentIndex > 0).map { a =>
        val (all, complete) = values(a).json
        Json.obj(
          "index"    -> Json.fromInt(a.argumentIndex),
          "values"   -> all,
          "complete" -> complete
        )
      }*),
      "settings" -> Json.arr(settings(call).take(MaxEntries).map { (name, value) =>
        val (all, complete) = value.json
        Json.obj("name" -> Json.fromString(name), "values" -> all, "complete" -> complete)
      }*),
      "from"       -> strings(source),
      "to"         -> strings(names),
      "into"       -> strings(calls),
      "returnedBy" -> strings(methodOf(call).filter(_ => isReturned).map(_.name)),
      "madeBy"     -> Json.arr(receiver.toList.flatMap(madeBy(_)).distinct.take(MaxEntries)*),
      "within" -> strings(methodOf(call).toList.flatMap(m =>
          Try(m.typeDecl.name.l).getOrElse(Nil)
      ))
    )
  end of
end CallFacts
