package io.appthreat.chennai.engine.handlers

import io.circe.Json
import io.shiftleft.codepropertygraph.generated.nodes.*
import io.shiftleft.semanticcpg.language.*

import scala.collection.mutable
import scala.util.Try

/** What a handler does to data: the calls, in it and in the functions of the project that it calls,
  * that run SQL, use a file or read or write a data model, and whether data of the request and of
  * the signed-in user reach each. Also the checks that a handler makes itself.
  */
final class Operations(project: AccessProject):
  import project.guards
  import guards.{argument, calleesOf, fileOf, isAccess, isOperator, lineOf}

  private val MaxDepth      = 3
  private val MaxFunctions  = 60
  private val MaxOperations = 40
  private val MaxSteps      = 600

  /** The tags of a call that say on their own that it is an operation. */
  private val Dangerous =
      Set("sql", "file-io", "shell-exec", "code-execution", "http-client", "ssrf")

  private val SqlText =
      """(?is)^\W{0,3}(select\s.+\sfrom\b|insert\s+into\b|update\s+\S+\s+set\b|delete\s+from\b)""".r
  private val SqlCalls =
      Set("query", "execute", "executemany", "exec", "raw", "prepare", "all", "run", "get", "each")

  private val Reads = Set(
    "find",
    "findone",
    "findall",
    "findbypk",
    "findbyid",
    "findandcountall",
    "findmany",
    "findunique",
    "findfirst",
    "count",
    "get",
    "filter",
    "all",
    "exists",
    "first",
    "getbyid",
    "getreferencebyid",
    "getone",
    "aggregate",
    "distinct",
    "countdocuments"
  )
  private val Writes = Set(
    "create",
    "bulkcreate",
    "update",
    "updateone",
    "updatemany",
    "findoneandupdate",
    "findbyidandupdate",
    "findbyidanddelete",
    "destroy",
    "save",
    "saveall",
    "remove",
    "delete",
    "deleteone",
    "deletemany",
    "deletebyid",
    "upsert",
    "increment",
    "decrement",
    "insert",
    "insertone",
    "insertmany",
    "replaceone",
    "findoneanddelete",
    "findoneandreplace",
    "get_or_create",
    "update_or_create",
    "add",
    "persist",
    "merge"
  )

  /** Names of what holds the data of a model: `Order`, `BasketModel`, `userRepository`,
    * `Order.objects`, `db.session`, `prisma.user`.
    */
  private val Model =
      """^([A-Z]\w*(Model)?|\w*(Model|Repository|Repo|Dao)|entityManager)$|\.objects\b|""" +
          """\bdb\.session\b|^prisma\.|\.query\b|(?i:collection)$|\.collection\("""
  private val ModelReceiver = Model.r
  private val NoModel =
      Set(
        "Object",
        "Array",
        "Math",
        "JSON",
        "Promise",
        "Buffer",
        "String",
        "Number",
        "Date",
        "Map",
        "Set",
        "Files",
        "Paths",
        "Collections",
        "Arrays",
        "Optional",
        "List",
        "Objects",
        "Sequelize"
      )

  /** How a function got its arguments on the way from the handler. */
  private final case class Frame(method: Method, call: Option[(Call, Frame)], depth: Int = 0)

  private def readable(e: AstNode): String = SourceText.readable(e.code)

  private def model(call: Call): Option[String] =
    val name = call.name.toLowerCase
    val write =
        if Writes(name) then Some("model-write")
        else if Reads(name) || name.startsWith("findby") then Some("model-read")
        else None
    write.filter { _ =>
      val receiver = argument(call, 0).map {
          case c: Call => guards.shownCode(c)
          case i: Identifier if guards.isTemporary(i.name) =>
              guards.definitionsFor(i).flatMap(argument(_, 2)).headOption.fold(i.name) {
                  case c: Call => guards.shownCode(c)
                  case other   => readable(other)
              }
          case other => readable(other)
      }
      receiver.exists(r =>
          !NoModel(r.takeWhile(_ != '.')) && ModelReceiver.findFirstIn(r).isDefined
      ) || argument(call, 0).exists(isCollection(_, fileOf(call), 0))
    }
  end model

  private val Creation = """^new\s+([\w.]+\.)?(Collection|Datastore)\b""".r

  private val collections = mutable.Map.empty[(String, String), Boolean]

  /** Whether a value is a collection that the project creates, here or in a file that it imports.
    */
  private def isCollection(e: AstNode, file: String, depth: Int): Boolean =
    lazy val modules = JsModules(project)
    def created(name: String, in: String): Boolean =
        depth < 3 && collections.getOrElseUpdate(
          (name, in),
          modules.assigned(name, in).exists(v =>
              Creation.findFirstIn(v.code).isDefined || v.ast.isCall.name("<operator>.new")
                  .code.l.exists(Creation.findFirstIn(_).isDefined)
          )
        )
    modules.isScript(file) && (e match
      case i: Identifier if guards.isTemporary(i.name) =>
          guards.definitionsFor(i).flatMap(argument(_, 2)).exists(isCollection(_, file, depth + 1))
      case i: Identifier => created(i.name, file) || modules.imported(i.name, file).exists {
              case (from, Some(member)) => created(member, from)
              case _                    => false
          }
      case c: Call if isAccess(c) =>
          (argument(c, 1), argument(c, 2)) match
            case (Some(owner: Identifier), Some(member)) =>
                modules.imported(owner.name, file).exists((from, _) => created(member.code, from))
            case _ => false
      case _ => false
    )
  end isCollection

  private def sql(call: Call): Boolean =
      SqlCalls(call.name) && call.argument.l.filter(_.argumentIndex > 0).exists(a =>
          SqlText.findFirstIn(guards.unquote(a.code)).isDefined
      )

  private def tags(call: Call): List[String] =
    val own = call.tag.name.l.distinct.filter(Dangerous)
    val more =
        if own.contains("sql") then Nil
        else if sql(call) then List("sql")
        else model(call).toList
    (own ++ more).distinct

  private def callees(call: Call): List[Method] =
      if isOperator(call) then Nil
      else
        calleesOf(call).filterNot(_.isExternal) match
          case Nil if fileOf(call).matches(".*\\.[cm]?[jt]sx?") =>
              JsModules(project).functionOf(call).toList
          case found => found

  /** The functions that a handler runs, with how each got its arguments. */
  private def reached(handlers: List[Method]): List[Frame] =
    val seen  = mutable.LinkedHashMap.empty[Method, (Frame, Int)]
    var queue = handlers.map(m => (Frame(m, None), 0))
    while queue.nonEmpty && seen.size < MaxFunctions do
      val (frame, depth) = queue.head
      queue = queue.tail
      if !seen.contains(frame.method) then
        seen(frame.method) = (frame, depth)
        // What is written inside a function runs for it.
        val inner = frame.method.ast.isMethodRef.l
            .flatMap(r => project.methodByFullName.get(r.methodFullName))
            .map(m => (Frame(m, frame.call, depth), depth))
        val called =
            if depth >= MaxDepth then Nil
            else
              frame.method.ast.isCall.l.filterNot(isOperator).flatMap(c =>
                  callees(c).map(m => (Frame(m, Some(c -> frame), depth + 1), depth + 1))
              )
        queue = queue ++ inner ++ called
    if queue.nonEmpty && seen.size >= MaxFunctions then
      project.cannot(
        s"only $MaxFunctions functions of the handler at " +
            s"${fileOf(handlers.head)}:${lineOf(handlers.head)} were looked at"
      )
    seen.values.map(_._1).toList
  end reached

  /** Whether data of the request, and of the signed-in user, reach an expression. `ofUser` are the
    * parts of the request that a protection of the route has set from the signed-in user.
    */
  private def reaching(
    expression: AstNode,
    frame: Frame,
    handlers: Set[Method],
    ofUser: Set[String]
  ): (Boolean, Boolean) =
    var input     = false
    var principal = false
    var steps     = 0
    val seen      = mutable.Set.empty[AstNode]
    def walk(node: AstNode, at: Frame): Unit =
      steps += 1
      if steps <= MaxSteps && seen.add(node) then visit(node, at, 0)
    def visit(node: AstNode, at: Frame, depth: Int): Unit =
      var whole = false
      node match
        case c: Call if isAccess(c) || !isOperator(c) =>
            val code = project.names.of(c)
            if isAccess(c) then
              if ofUser.exists(f => code == f || code.startsWith(f + ".")) then
                principal = true
                whole = true
              else
                if DataNames.input(code) then input = true
                if DataNames.principal(code) then principal = true
            else if PrincipalCall.findFirstIn(code.takeWhile(_ != '(')).isDefined then
              principal = true
            else if DataNames.input(code.takeWhile(_ != '(')) then input = true
        case i: Identifier => follow(i, at)
        case _             =>
      if !whole && depth < 200 then node.astChildren.l.foreach(visit(_, at, depth + 1))
    def follow(i: Identifier, at: Frame): Unit =
      if i.name == "current_user" then principal = true
      at.method.parameter.l.find(p => p.name == i.name && p.name != "this") match
        case Some(p) if handlers.contains(at.method) =>
            if isPrincipal(p) then principal = true
            else if isInput(at.method, p) then input = true
        case Some(p) =>
            at.call.foreach((call, from) =>
                call.argument.l.find(a =>
                    a.argumentName.contains(p.name) ||
                        a.argumentName.isEmpty && a.argumentIndex == p.index
                ).foreach(walk(_, from))
            )
        case None =>
      // In Python a parameter with a default is assigned to itself.
      guards.definitionsOf(at.method).filter(_._1 == i.name).map(_._2)
          .filterNot(guards.inside(i, _)).flatMap(argument(_, 2))
          .filterNot(v => v.code.contains(s"${i.name} passed"))
          .foreach(walk(_, at))
    end follow
    walk(expression, frame)
    (input, principal)
  end reaching

  private val PrincipalCall =
      ("""(?i)(^|\.)(current_?user|get_current_user|get_jwt_identity|getPrincipal|""" +
          """getUserPrincipal|getAuthentication|getRemoteUser)$|authenticatedUsers\.|""" +
          """\bPrincipal\b""").r

  private def isPrincipal(p: MethodParameterIn): Boolean =
    val declared = p.typeFullName + " " + p.code
    declared.matches(
      "(?s).*\\b(Principal|Authentication|UserDetails|AuthenticationPrincipal)\\b.*"
    ) ||
    p.name == "current_user" || dependencyOf(p).exists(
      _.matches("(?i).*(user|principal|identity|token|auth).*")
    )

  /** What `user=Depends(current_user)` of a FastAPI handler depends on. */
  private def dependencyOf(p: MethodParameterIn): Option[String] =
      Try(p.method).toOption.flatMap { m =>
        val name = s"<default>${m.name}.${p.name}"
        project.callsByFile.getOrElse(m.filename, Nil).find(c =>
            c.name == "<operator>.assignment" && argument(c, 1).exists(_.code == name)
        ).flatMap(argument(_, 2)).map(_.code).filter(_.startsWith("Depends("))
      }

  private def isInput(method: Method, p: MethodParameterIn): Boolean =
    val file = method.filename
    if file.endsWith(".py") then p.name != "self" && p.name != "request" && dependencyOf(p).isEmpty
    else if file.endsWith(".java") then
      p.code.contains("@") || p.tag.name.l.contains("framework-input")
    else false

  private val KeyName = """(?i:^_?id$|^pk$|uid$)|[a-z]Id$|_id$""".r

  /** The calls whose first argument is the id of a record. */
  private val ByKey = Set(
    "findbypk",
    "findbyid",
    "getbyid",
    "getreferencebyid",
    "findbyidandupdate",
    "findbyidanddelete",
    "deletebyid"
  )

  /** The calls whose first argument says which records are meant. */
  private val Filtered = Set(
    "find",
    "findone",
    "update",
    "updateone",
    "remove",
    "delete",
    "deleteone",
    "findoneandupdate",
    "findoneanddelete",
    "findoneandreplace",
    "replaceone"
  )

  private val SqlKey = """(?is)\bwhere\b.*?\b(\w*id|pk)\s*=""".r

  /** The values that the fields of an object literal are given, at any depth. */
  private def fields(object_ : AstNode): List[(String, Expression)] =
      object_.ast.isCall.name("<operator>.assignment").l.flatMap { a =>
          argument(a, 1).collect { case c: Call if isAccess(c) => argument(c, 2) }.flatten
              .map(_.code).zip(argument(a, 2))
      }

  /** Whether a call picks its record by an id that is made from the request. */
  private def byId(call: Call, found: List[String], input: Expression => Boolean): Boolean =
    val name   = call.name.toLowerCase
    val passed = call.argument.l.filter(_.argumentIndex > 0).sortBy(_.argumentIndex)
    def keyed(all: List[(String, Expression)]) =
        all.exists((field, value) => KeyName.findFirstIn(field).isDefined && input(value))
    if found.contains("sql") then
      passed.exists(a => SqlKey.findFirstIn(a.code).isDefined) && passed.exists(input)
    else if !found.exists(_.startsWith("model-")) then false
    else
      // `get(id=oid)` and `filter(pk=oid)` name the field with the argument.
      passed.exists(a => a.argumentName.exists(KeyName.findFirstIn(_).isDefined) && input(a)) ||
      passed.headOption.exists { first =>
        val entries = fields(first)
        if entries.isEmpty then ByKey(name) && input(first)
        else
          val where = entries.filter(_._1 == "where").flatMap(w => fields(w._2))
          keyed(where) || Filtered(name) && !entries.exists(_._1 == "where") && keyed(entries)
      }

  private def operation(
    call: Call,
    found: List[String],
    frame: Frame,
    roots: Set[Method],
    ofUser: Set[String]
  ): Json =
    val (input, principal)         = reaching(call, frame, roots, ofUser)
    def fromRequest(e: Expression) = reaching(e, frame, roots, ofUser)._1
    Json.obj(
      "byId"      -> Json.fromBoolean(!principal && byId(call, found, fromRequest)),
      "code"      -> Json.fromString(guards.shownCode(call)),
      "file"      -> Json.fromString(fileOf(call)),
      "line"      -> Json.fromInt(lineOf(call)),
      "tags"      -> Json.arr(found.map(Json.fromString)*),
      "depth"     -> Json.fromInt(frame.depth),
      "input"     -> Json.fromBoolean(input),
      "principal" -> Json.fromBoolean(principal)
    )

  def of(route: Route): List[Json] =
    val roots = route.functions.toSet
    val found = mutable.LinkedHashMap.empty[Call, Json]
    val ofUser =
        route.protections.flatMap(_.definition).flatMap(project.conducts.setFromUser).toSet
    reached(route.functions).foreach { frame =>
        frame.method.ast.isCall.l.foreach { c =>
            if !found.contains(c) then
              val of = tags(c)
              if of.nonEmpty then found(c) = operation(c, of, frame, roots, ofUser)
        }
    }
    // Of a chain such as `query(..).filter(..).first()` the whole is listed.
    val chains = found.keys.toList.map(c => c -> (fileOf(c), lineOf(c), guards.shownCode(c)))
    val parts = chains.collect {
        case (c, (file, line, text))
            if chains.exists((_, other) =>
                other._1 == file && other._2 == line && other._3.startsWith(text + ".")
            ) => c
    }.toSet
    val sorted = found.toList.filterNot((c, _) => parts(c)).sortBy((c, _) => (fileOf(c), lineOf(c)))
    if sorted.sizeIs > MaxOperations then
      project.cannot(
        s"only $MaxOperations operations are listed for ${route.file}:${route.line}"
      )
    sorted.take(MaxOperations).map(_._2)
  end of

  // ------------------------------------------------------------------ checks in a handler

  private val Refusal =
      """\b40[13]\b|(?i)unauthori[sz]ed|forbidden|accessdenied|permissiondenied""".r

  /** The conditions of a handler that leave it early and read the signed-in user, or refuse the
    * request, and those without whose signed-in user it does not go on.
    */
  def bodyChecks(method: Method): List[Protection] =
      method.ast.isControlStructure.l.filter(_.controlStructureType == "IF").flatMap { s =>
          guards.conditionOf(s).flatMap { condition =>
            val branches = s.astChildren.l.filter(_.order > 1)
            val leaving  = branches.filter(guards.leaves)
            val inside   = guards.methodOf(condition).getOrElse(method)
            val required = project.conducts.requiresUser(s, inside)
            val refuses = required || leaving.exists(b =>
                b.ast.l.exists(n =>
                    Refusal.findFirstIn(n.code).isDefined || project.conducts.refuses(n.code)
                )
            )
            Option.when(
              required || leaving.nonEmpty &&
                  (refuses || DataNames.principal(project.names.of(condition)))
            )(
              Protection(
                SourceText.line(condition.code, 120),
                "body",
                SourceText.line(condition.code),
                fileOf(condition),
                lineOf(condition),
                None,
                reads = project.readsOf(condition.ast.l),
                conduct = Conduct(
                  Some(refuses),
                  Some(project.conducts.signedIn(condition, inside) ||
                      project.conducts.identity(project.names.of(condition))),
                  None
                )
              )
            )
          }
      }.take(10)
end Operations
