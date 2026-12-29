package io.appthreat.chennai.engine.handlers

import io.appthreat.dataflowengineoss.language.Path
import io.circe.Json
import io.shiftleft.codepropertygraph.Cpg
import io.shiftleft.codepropertygraph.generated.nodes.*
import io.shiftleft.semanticcpg.language.*

import java.util.regex.Pattern
import scala.collection.mutable
import scala.util.Try

/** What the graph says about a path to a sink: the conditions that control it, the calls that the
  * value passes, where the value of the sink comes from and the fixed text that it starts with.
  *
  * These are facts and no verdicts. The client decides with its rules which of them make a path
  * harmless. Whatever cannot be told is `null` or missing, and never guessed.
  */
object GuardHandler:

  /** The most calls that one request by `code` or `name` answers. */
  private val DefaultCalls = 100

  /** The most conditions and calls listed for one call. */
  private val MaxPerCall = 40

  /** `guards` with `records`, each `{kind, file, line, name}`, answers for each record of a memory
    * error in C the line of the check that rules it out, or `null`.
    *
    * With `code` or `name`, regular expressions that a whole call has to match, it answers for each
    * such call the conditions on the way to it and the calls that happen before it.
    */
  def command(cpg: Cpg, args: io.circe.HCursor): Either[String, Json] =
      args.get[List[Json]]("records").toOption match
        case Some(records) => Right(checks(cpg, records))
        case None          => conditionsOfCalls(cpg, args)

  private def checks(cpg: Cpg, records: List[Json]): Json =
    val guards = MemoryGuards(cpg, Guards(cpg))
    val lines = records.map { record =>
      val c = record.hcursor
      val found =
          for
            kind <- c.get[String]("kind").toOption
            file <- c.get[String]("file").toOption
            line <- c.get[Int]("line").toOption
            name <- c.get[String]("name").toOption
            at   <- Try(guards.memory(kind, file, line, name)).toOption.flatten
          yield at
      found.fold(Json.Null)(Json.fromInt)
    }
    Json.obj("checks" -> Json.arr(lines*))

  private def conditionsOfCalls(cpg: Cpg, args: io.circe.HCursor): Either[String, Json] =
    def text(key: String) = args.get[String](key).toOption.filter(_.nonEmpty)
    val code              = text("code")
    val name              = text("name")
    if code.isEmpty && name.isEmpty then
      return Left("guards requires 'records', or 'code' or 'name' of a call")
    def pattern(p: Option[String]) =
        p.map(Pattern.compile(_, Pattern.DOTALL))
    Try((pattern(code), pattern(name))).toEither.left
        .map(e => s"not a regular expression: ${e.getMessage}")
        .map { (codes, names) =>
          val guards = Guards(cpg)
          val limit  = args.get[Int]("limit").getOrElse(DefaultCalls).max(0)
          val found = cpg.call.l.filter { c =>
              (code.isEmpty || !guards.isAccess(c)) && codes.forall(p =>
                  p.matcher(c.code).matches || p.matcher(SourceText.readable(c.code)).matches
              ) && names.forall(_.matcher(c.name).matches)
          }
          val shown = found.take(limit)
          Json.obj(
            "calls" -> Json.arr(shown.map(callJson(guards, _))*),
            "total" -> Json.fromInt(found.size),
            "shown" -> Json.fromInt(shown.size)
          )
        }
  end conditionsOfCalls

  private def callJson(guards: Guards, call: Call): Json =
    def place(node: AstNode, more: (String, Json)*) = Json.obj(
      Seq(
        "code" -> Json.fromString(node match
          case c: Call => guards.shownCode(c)
          case n       => SourceText.line(n.code)
        ),
        "file" -> Json.fromString(guards.fileOf(node)),
        "line" -> Json.fromInt(guards.lineOf(node))
      ) ++ more*
    )
    val conditions = guards.conditions(call).sortBy(c => guards.lineOf(c.root)).take(MaxPerCall)
    val before = guards.callsOnEveryWay(call).filter(c =>
        !guards.isOperator(c) && c.name != "import" && c.name.nonEmpty && !guards.inside(c, call) &&
            !guards.inside(call, c) && !guards.isInCondition(c)
    ).take(MaxPerCall)
    Json.obj(
      "call" -> place(
        call,
        "method" -> Json.fromString(guards.methodOf(call).fold("")(_.name))
      ),
      "conditions" -> Json.arr(conditions.map(c =>
          place(c.root, "holds" -> c.value.fold(Json.Null)(Json.fromBoolean))
      )*),
      "before" -> Json.arr(before.map(place(_))*)
    )
  end callJson

end GuardHandler

/** The questions about one graph. It remembers what it found, so make one for each request. */
final class Guards(cpg: Cpg, settingWords: Seq[String] = Nil):

  private val SetUpMethods = Set("<module>", "<global>", "<clinit>", "<init>", "__init__")

  private val RequestNames =
      Set(
        "fetch",
        "$fetch",
        "get",
        "post",
        "put",
        "patch",
        "delete",
        "head",
        "request",
        "stream",
        "got",
        "needle",
        "ky",
        "axios"
      )
  private val ScriptFile = "(?i).*\\.([cm]?[jt]sx?|vue|svelte|astro)".r

  /** The most functions that a value is followed through. */
  private val MaxDepth = 6

  /** The most expressions that are looked at for one path. */
  private val MaxSteps = 300

  /** The most entries of each list of one path. */
  private val MaxEntries = 40

  /** Names that stand for the request or the object, and not for a value in it. */
  private val Common =
      Set("request", "req", "res", "response", "args", "this", "self", "ctx", "context", "$this")

  private val NumberCalls = Set(
    "int",
    "float",
    "parseInt",
    "parseFloat",
    "Number",
    "parseLong",
    "intval",
    "floatval",
    "Atoi",
    "ParseInt",
    "fromString",
    "uuid4",
    "randomUUID",
    "token_hex",
    "time",
    "UUID",
    "boolval"
  )
  private val RouteCalls = Set("reverse", "reverse_lazy", "url_for", "route", "to_route")
  private val LeaveCalls =
      Set("<operator>.throw", "<operator>.raise", "exit", "_exit", "abort", "die", "panic")
  private val Assignment = "<operator>\\.assignment.*"

  private val CFile = "(?i)(?s).*\\.(c|cc|cpp|cxx|c\\+\\+|h|hh|hpp|hxx)".r

  /** The types of C whose values are numbers, which cannot carry text. A `char` can. */
  private val NumberType =
      ("(const |volatile |static |unsigned |signed |long |short )*" +
          "(int|long|short|unsigned|signed|float|double|bool|_Bool|s?size_t|off_t|time_t|pid_t|" +
          "u?int(8|16|32|64|max|ptr)_t)( const)?").r

  /** The functions of C that write text to the memory of their first argument, with the position of
    * the first argument that they write there.
    */
  private val CopyCalls = Map(
    "strcpy"  -> 2,
    "strncpy" -> 2,
    "strcat"  -> 2,
    "strncat" -> 2,
    "strlcpy" -> 2,
    "strlcat" -> 2,
    "stpcpy"  -> 2,
    "memcpy"  -> 2,
    "memmove" -> 2,
    "wcscpy"  -> 2,
    "wcsncpy" -> 2,
    "wcscat"  -> 2,
    "wcsncat" -> 2
  )
  private val FormatCalls =
      Map("sprintf" -> 2, "vsprintf" -> 2, "snprintf" -> 3, "vsnprintf" -> 3, "swprintf" -> 3)

  /** Functions of C that only read the memory they are given, or empty it. */
  private val ReadingCalls = Set(
    "strlen",
    "wcslen",
    "strcmp",
    "strncmp",
    "strcasecmp",
    "strncasecmp",
    "memcmp",
    "printf",
    "fprintf",
    "puts",
    "fputs",
    "perror",
    "syslog",
    "free",
    "memset",
    "bzero",
    "system",
    "popen",
    "pclose",
    "fopen",
    "open",
    "access",
    "stat",
    "unlink",
    "remove",
    "execl",
    "execlp",
    "execle",
    "execv",
    "execve",
    "execvp"
  )

  /** Comparisons of C, which give 0 for two equal texts. */
  private val CompareCalls = Set("strcmp", "strcasecmp", "stricmp", "_stricmp", "wcscmp")

  private val dominators = mutable.Map.empty[CfgNode, Set[CfgNode]]
  private val definitions =
      mutable.Map.empty[Method, List[(String, Call)]]
  private val structures          = mutable.Map.empty[Method, List[ControlStructure]]
  private val dominating          = mutable.Map.empty[CfgNode, List[Call]]
  private val reachingDefinitions = mutable.Map.empty[Identifier, (List[Call], Boolean)]

  // ------------------------------------------------------------------ small things

  private[handlers] def parent(node: AstNode): Option[AstNode] =
      Try(node.astParent).toOption.flatMap {
          case a: AstNode => Option(a)
          case null       => None
      }

  private[handlers] def fileOf(node: AstNode): String =
      Try(node.file.name.headOption.getOrElse("")).getOrElse("").replace("<unknown>", "")

  private[handlers] def lineOf(node: AstNode): Int = node.lineNumber.map(_.toInt).getOrElse(0)

  private[handlers] def methodOf(node: CfgNode): Option[Method] = node match
    case m: Method => Some(m)
    case c         => Try(Option(c.method)).toOption.flatten

  private[handlers] def isOperator(c: Call): Boolean = c.name.startsWith("<operator")

  private[handlers] def argument(c: Call, at: Int): Option[Expression] =
      c.argument.l.find(_.argumentIndex == at)

  private[handlers] def inside(node: AstNode, tree: AstNode): Boolean =
      Iterator.iterate(Option(node))(_.flatMap(parent)).takeWhile(_.isDefined).take(200)
          .exists(_.contains(tree))

  private[handlers] def dominatorsOf(node: CfgNode): Set[CfgNode] =
      dominators.getOrElseUpdate(node, Try(node.dominatedBy.toSet).getOrElse(Set.empty))

  private def structuresOf(method: Method): List[ControlStructure] =
      structures.getOrElseUpdate(method, method.ast.isControlStructure.l)

  /** The names that a method gives a value, with the assignment. */
  private[handlers] def definitionsOf(method: Method): List[(String, Call)] =
      definitions.getOrElseUpdate(
        method,
        method.ast.isCall.l.flatMap { c =>
            if c.name.matches(Assignment) || c.name.matches(
                "<operator>\\.(post|pre)(Increment|Decrement)"
              )
            then
              argument(c, 1).collect {
                  case i: Identifier => i.name -> c
                  case f: Call       => f.code -> c
              }
            else Nil
        }
      )

  // ------------------------------------------------------------------ tracked values

  /** The names and expressions under which one method has the value of a path. */
  private[handlers] final case class Tracked(names: Set[String], codes: Set[String]):
    def nonEmpty: Boolean = names.nonEmpty || codes.nonEmpty

    def uses(node: AstNode): Boolean =
        node.ast.exists {
            case i: Identifier => names.contains(i.name)
            case c: Call       => codes.contains(c.code)
            case _             => false
        }

    /** Whether the node is the value itself, and not a part of it or something made from it. A
      * change of letter case or of the space around it leaves it what it was.
      */
    def is(node: AstNode): Boolean = node match
      case i: Identifier                                        => names.contains(i.name)
      case c: Call if codes.contains(c.code)                    => true
      case c: Call if SameValue(c.name) && c.argument.size == 1 => c.argument.l.exists(is)
      case _                                                    => false

  private val SameValue = Set(
    "lower",
    "upper",
    "casefold",
    "strip",
    "trim",
    "toLowerCase",
    "toUpperCase",
    "toString",
    "str",
    "strtolower",
    "strtoupper"
  )

  private[handlers] def isAccess(c: Call): Boolean =
      c.name == "<operator>.fieldAccess" || c.name == "<operator>.indexAccess" ||
          c.name == "<operator>.indirectFieldAccess"

  private[handlers] def isTemporary(name: String): Boolean =
      name.startsWith("tmp") || name.startsWith("$obj") || name.startsWith("_tmp")

  /** What the path has in each method, and what is made from it there. */
  private[handlers] def tracked(elements: List[AstNode]): Map[Method, Tracked] =
    val named = elements.flatMap {
        case i: Identifier if !Common(i.name) && !isTemporary(i.name) =>
            methodOf(i).map(m => (m, Some(i.name), None))
        case p: MethodParameterIn if !Common(p.name) =>
            Try(p.method).toOption.map(m => (m, Some(p.name), None))
        case c: Call if !isOperator(c) || isAccess(c) =>
            methodOf(c).map(m => (m, None, Some(c.code)))
        case _ => None
    }
    named.groupBy(_._1).map { (method, all) =>
      val codes = all.flatMap(_._3).toSet
      method -> derived(method, all.flatMap(_._2).toSet, codes)
    }

  /** What a method has of these names and expressions, and of what it makes from them. */
  private def derived(method: Method, start: Set[String], codes: Set[String]): Tracked =
    var names = start
    var more  = true
    var round = 0
    while more && round < 3 do
      val direct = Tracked(names, codes)
      val added = definitionsOf(method).collect {
          case (name, c)
              if !names(name) && !isTemporary(name) && c.argument.l.drop(1)
                  .exists(direct.uses) => name
      }
      more = added.nonEmpty
      names ++= added
      round += 1
    Tracked(names, codes)

  /** Whether no name of `names` gets another value on a way from `check` to `use`. */
  private[handlers] def unchanged(check: CfgNode, use: CfgNode, names: Set[String]): Boolean =
      methodOf(use).forall { method =>
        val written = definitionsOf(method).collect { case (n, c) if names(n) => c: CfgNode }.toSet
        if written.isEmpty then true
        else
          def reachable(from: CfgNode): Set[CfgNode] =
            val seen = mutable.Set.empty[CfgNode]
            var work = from.cfgNext.l
            while work.nonEmpty && seen.size < 5000 do
              val next = work.head
              work = work.tail
              if next != check && !seen(next) then
                seen += next
                if next != use then work = next.cfgNext.l ++ work
            seen.toSet
          val after = reachable(check)
          // An assignment counts where the use is behind it. The value that it gives may be made
          // of the checked one, which is what the path shows.
          !written.filter(after).exists(a => a != use && !inside(use, a) && reachable(a)(use))
      }

  // ------------------------------------------------------------------ conditions

  /** A condition on the way to a node, with the value it has there. */
  private[handlers] final case class Cond(root: Expression, value: Option[Boolean])

  /** Whether a statement never goes on to what comes after its block. */
  private[handlers] def leaves(node: AstNode): Boolean = node match
    case _: Return => true
    case c: Call => LeaveCalls(c.name) || c.code.startsWith("sys.exit(") ||
        c.code.startsWith("process.exit(")
    case s: ControlStructure =>
        s.controlStructureType match
          case "BREAK" | "CONTINUE" | "GOTO" | "THROW" => true
          case "IF" =>
              val children = s.astChildren.l.filter(_.order > 1)
              children.sizeIs == 2 && children.forall(leaves)
          case "ELSE" => s.astChildren.exists(leaves)
          case _      => false
    case b: Block   => b.astChildren.exists(leaves)
    case u: Unknown => u.code.startsWith("throw ") || u.code.startsWith("raise ")
    case _          => false

  private val Jumps = Set("BREAK", "CONTINUE", "GOTO")

  /** Whether a branch keeps the program from getting to `node`. A `break` out of a loop or a `goto`
    * can lead to it as well, unless the condition is asked again on the way.
    */
  private def leavesBefore(branch: AstNode, node: CfgNode, condition: CfgNode): Boolean =
      leaves(branch) && {
          val seen = mutable.Set.empty[CfgNode]
          var work = branch.ast.isControlStructure.l
              .filter(s => Jumps(s.controlStructureType)).flatMap(_.cfgNext.l)
          while work.nonEmpty && !seen(node) && seen.size < 5000 do
            val next = work.head
            work = work.tail
            if next != condition && !seen(next) then
              seen += next
              work = next.cfgNext.l ++ work
          !seen(node) && seen.size < 5000
      }

  private[handlers] def conditionOf(s: ControlStructure): Option[Expression] =
      s.condition.l.headOption.collect { case e: Expression => e }

  /** The conditions on the way to `node` in its method. */
  private[handlers] def conditions(node: CfgNode): List[Cond] =
    val found = mutable.ListBuffer.empty[Cond]
    // Around the node.
    var child: AstNode = node
    var up             = parent(node)
    var depth          = 0
    while up.isDefined && depth < 100 do
      (up.get, child) match
        case (c: Call, e: Expression) if c.name == "<operator>.conditional" =>
            if e.argumentIndex > 1 then
              argument(c, 1).foreach(x => found += Cond(x, Some(e.argumentIndex == 2)))
        case (c: Call, e: Expression)
            if c.name == "<operator>.logicalAnd" || c.name == "<operator>.logicalOr" =>
            if e.argumentIndex == 2 then
              argument(c, 1).foreach(x =>
                  found += Cond(x, Some(c.name == "<operator>.logicalAnd"))
              )
        case (s: ControlStructure, b) if s.controlStructureType == "IF" =>
            if b.order == 2 then conditionOf(s).foreach(x => found += Cond(x, Some(true)))
            else if b.order > 2 then conditionOf(s).foreach(x => found += Cond(x, Some(false)))
        case (s: ControlStructure, b) if s.controlStructureType == "WHILE" =>
            if b.order == 2 then conditionOf(s).foreach(x => found += Cond(x, Some(true)))
        case _ =>
      child = up.get
      up = parent(child)
      depth += 1
    end while
    // Before the node, where a branch leaves.
    methodOf(node).foreach { method =>
      lazy val before = dominatorsOf(node)
      structuresOf(method).filter(_.controlStructureType == "IF").foreach { s =>
          conditionOf(s).foreach { c =>
              if before(c) && !inside(node, s) then
                val branches = s.astChildren.l.filter(_.order > 1)
                val first    = branches.find(_.order == 2).exists(leavesBefore(_, node, c))
                val second   = branches.find(_.order > 2).exists(leavesBefore(_, node, c))
                if first != second then found += Cond(c, Some(second))
          }
      }
      // What else the graph makes the node depend on, such as a switch.
      Try(node.controlledBy.collectAll[Expression].l).getOrElse(Nil).foreach { c =>
          if !found.exists(f => inside(c, f.root) || inside(f.root, c)) && parent(c).exists {
                case s: ControlStructure => s.controlStructureType != "IF"
                case _                   => false
            }
          then found += Cond(c, None)
      }
    }
    found.toList
  end conditions

  private def negates(op: String): Boolean = Set(
    "<operator>.notEquals",
    "<operator>.isNot",
    "<operator>.notIn",
    "<operator>.instanceOfNot"
  ).contains(op)

  private def booleanLiteral(e: Expression): Option[Boolean] = e match
    case l: Literal if l.code.equalsIgnoreCase("true")  => Some(true)
    case l: Literal if l.code.equalsIgnoreCase("false") => Some(false)
    case _                                              => None

  private val Equality = Set(
    "<operator>.equals",
    "<operator>.notEquals",
    "<operator>.is",
    "<operator>.isNot"
  )

  /** What is known of the parts of a condition that has the value `value`: each call or test that
    * is in it, with the value that it has then, when that follows.
    */
  private def parts(node: Expression, value: Option[Boolean]): List[(Call, Option[Boolean])] =
      node match
        case c: Call =>
            val args = c.argument.l
            c.name match
              case "<operator>.logicalNot" =>
                  args.flatMap(parts(_, value.map(!_)))
              case "<operator>.logicalAnd" =>
                  args.flatMap(parts(_, value.filter(_ == true)))
              case "<operator>.logicalOr" =>
                  args.flatMap(parts(_, value.filter(_ == false)))
              case op if Equality(op) && args.exists(booleanLiteral(_).isDefined) =>
                  val literal = args.flatMap(booleanLiteral).head
                  val same    = literal != negates(op)
                  args.filter(booleanLiteral(_).isEmpty)
                      .flatMap(parts(_, value.map(v => v == same)))
              case op =>
                  val held = if negates(op) then value.map(!_) else value
                  (c, held) :: c.ast.isCall.l.filter(_ != c).map(_ -> held)
        case _ => Nil

  // ------------------------------------------------------------------ fixed values

  private def isFixedExpression(e: AstNode, depth: Int): Boolean = e match
    case _: Literal | _: TypeRef | _: MethodRef => true
    case c: Call
        if c.name.matches(
          "<operator>\\.(arrayInitializer|listLiteral|dictLiteral|setLiteral|tupleLiteral|arrayLiteral)"
        ) || c.name.endsWith("Array.factory") || Set(
          "Set",
          "List",
          "Map",
          "of",
          "asList",
          "frozenset",
          "set",
          "tuple"
        )
            .contains(c.name) =>
        depth < 4 && c.argument.l.filterNot(a => a.argumentIndex == 0 || a.code == c.name)
            .forall(isFixedExpression(_, depth + 1))
    case c: Call if c.name.matches(Assignment) =>
        argument(c, 2).exists(isFixedExpression(_, depth + 1))
    case c: Call if c.name == "<operator>.keyValue" || c.name == "<operator>.alloc" =>
        c.argument.forall(isFixedExpression(_, depth + 1))
    case c: Call if c.name == "<init>" =>
        c.argument.l.filter(_.argumentIndex > 0).forall(isFixedExpression(_, depth + 1))
    case b: Block =>
        depth < 4 && b.astChildren.l.forall {
            case _: Local      => true
            case i: Identifier => isTemporary(i.name)
            case other         => isFixedExpression(other, depth + 1)
        }
    case i: Identifier => isTemporary(i.name)
    case _             => false

  /** Whether an expression is a list, set or map of fixed values, or a name of one that is never
    * changed.
    */
  private def isFixedTable(e: Expression): Boolean = e match
    case i: Identifier => isFixedName(i, i.name, Set.empty)
    case f: Call if isAccess(f) =>
        argument(f, 2).exists(field => isFixedName(f, field.code, Set.empty))
    case other => !other.isInstanceOf[Literal] && isFixedExpression(other, 0)

  /** Whether `name`, in the method and the file of `at`, is one table of fixed values. */
  private def isFixedName(at: CfgNode, name: String, seen: Set[String]): Boolean =
    val owners = (methodOf(at).toList ++ fileMethods(fileOf(at))).distinct
    val assigned = owners.flatMap(definitionsOf).collect {
        case (n, c) if n == name || n.endsWith("." + name) => c
    }
    val changed = owners.flatMap(_.ast.isCall.l).exists { c =>
      val receiver = argument(c, 0).orElse(argument(c, 1)).map(_.code)
      (Set("push", "append", "add", "put", "set", "update", "insert", "unshift", "splice")
          .contains(c.name) && receiver.contains(name)) ||
      (c.name.matches(Assignment) && argument(c, 1).exists {
          case a: Call => isAccess(a) && argument(a, 1).exists(_.code == name)
          case _       => false
      })
    }
    // `from .targets import PAGES`.
    val imported = assigned.flatMap(argument(_, 2)).collect {
        case c: Call if c.name == "import" => c.argument.l.map(_.code.replace("\"", ""))
    }
    if changed || assigned.isEmpty then false
    else if imported.nonEmpty then
      val module = imported.head.filter(_.nonEmpty).dropRight(1).lastOption
          .map(_.split("\\.").filter(_.nonEmpty).lastOption.getOrElse("")).getOrElse("")
      !seen(name) && module.nonEmpty && assigned.sizeIs == 1 &&
      moduleMethods.keys.filter(f => f == s"$module.py" || f.endsWith(s"/$module.py")).toList
          .sorted.headOption.flatMap(fileMethods(_).headOption)
          .exists(isFixedName(_, name, seen + name))
    else assigned.forall(isFixedExpression(_, 0))
  end isFixedName

  private val OwnObject = Set("self", "this", "$this", "cls")

  /** The functions that a call can run. The graph has no edge for a method that the object of the
    * call inherits, so the class of the method and its bases are asked for one of that name.
    */
  private[handlers] def calleesOf(call: Call): List[Method] =
    val resolved = Try(call.callee(using NoResolve).l).getOrElse(Nil)
    if resolved.exists(!_.isExternal) || isOperator(call) ||
      !argument(call, 0).exists(a => OwnObject(a.code))
    then resolved
    else
      val own = methodOf(call).flatMap(m => Try(m.typeDecl.l.headOption).getOrElse(None))
      def inherited(types: List[TypeDecl], depth: Int): List[Method] =
        val found = types.flatMap(_.ast.isMethod.nameExact(call.name).l).filterNot(_.isExternal)
        if found.nonEmpty || types.isEmpty || depth > 4 then found
        else
          val bases = types.flatMap(_.inheritsFromTypeFullName).distinct.flatMap(base =>
              cpg.typeDecl.nameExact(base.split("[.:]").last).filterNot(_.isExternal).l
          )
          inherited(bases, depth + 1)
      val found = inherited(own.toList, 0)
      if found.isEmpty then resolved else found.distinct

  /** Whether no function of the project has the name of this call to a library. */
  private def isLibrary(c: Call): Boolean =
      (c.name != "fromString" || c.code.contains("UUID.")) && calleesOf(c).forall(_.isExternal)

  private lazy val moduleMethods: Map[String, List[Method]] =
      cpg.method.isExternal(false)
          .filter(m =>
              Set(":program", "<module>", "<global>", "<clinit>", "<init>").contains(m.name)
          )
          .l.groupBy(fileOf)

  private def fileMethods(file: String): List[Method] = moduleMethods.getOrElse(file, Nil)

  /** Why a condition leaves only known values, and whether that holds for an address only. */
  private final case class Proof(why: String, address: Boolean = false)

  private val Hosts = Set("netloc", "hostname", "host", "getHost")

  /** What `a.netloc` or `a.getHost()` reads its host from. */
  private def hostOf(e: Expression): Option[Expression] = e match
    case c: Call if isAccess(c) && argument(c, 2).exists(f => Hosts(f.code)) => argument(c, 1)
    case c: Call if Hosts(c.name)                                            => argument(c, 0)
    case _                                                                   => None

  private def comparesText(e: Expression): Boolean = e match
    case c: Call => CompareCalls(c.name)
    case _       => false

  private def isZero(e: Expression): Boolean = e.isInstanceOf[Literal] && e.code == "0"

  /** Why a condition that has the value `value` leaves only known values of the tracked one. */
  private def proves(node: Expression, value: Boolean, on: Tracked, depth: Int = 0): Option[Proof] =
      node match
        case c: Call =>
            val args                          = c.argument.l
            def of(x: Expression, v: Boolean) = proves(x, v, on, depth)
            def fixed                         = Proof("a comparison with a fixed value")
            c.name match
              case "<operator>.logicalNot" => args.headOption.flatMap(of(_, !value))
              case "<operator>.logicalAnd" | "<operator>.logicalOr" =>
                  val any = (c.name == "<operator>.logicalAnd") == value
                  val all = args.map(of(_, value))
                  if any then all.flatten.headOption
                  else if all.forall(_.isDefined) then all.headOption.flatten
                  else None
              case "<operator>.equals" | "<operator>.notEquals"
                  if args.exists(comparesText) && args.exists(isZero) =>
                  args.find(comparesText)
                      .flatMap(of(_, value != (c.name == "<operator>.equals")))
              case name if CompareCalls(name) =>
                  Option.when(!value && args.exists(on.is) && args.exists(_.isInstanceOf[Literal]))(
                    fixed
                  )
              case "<operator>.equals" | "<operator>.notEquals" =>
                  val meant  = value == (c.name == "<operator>.equals")
                  val valued = args.exists(on.is)
                  if meant && valued && args.exists(a =>
                        a.isInstanceOf[Literal] && a.code != "null"
                    )
                  then Some(fixed)
                  else
                    // The host of the value is compared with one that is not made from it.
                    val own = args.sizeIs == 2 && args.permutations.exists {
                        case List(one, other) => hostOf(one).exists(on.uses) && !on.uses(other) &&
                            hostOf(other).isDefined
                        case _ => false
                    }
                    Option.when(meant && own)(Proof("a comparison of the host", address = true))
              case "<operator>.in" | "<operator>.notIn" =>
                  val meant = value == (c.name == "<operator>.in")
                  Option.when(
                    meant && args.sizeIs == 2 && on.is(args.head) && isFixedTable(args(1))
                  )(Proof("a look into a fixed list"))
              case "equals" | "equalsIgnoreCase" =>
                  Option.when(
                    value && args.exists(on.is) && args.exists(_.isInstanceOf[Literal])
                  )(fixed)
              case "includes" | "contains" | "has" | "containsKey" | "in_array" =>
                  val (table, needle) =
                      if c.name == "in_array" then (argument(c, 2), argument(c, 1))
                      else (argument(c, 0), argument(c, 1))
                  Option.when(
                    value && needle.exists(on.is) && table.exists(isFixedTable)
                  )(Proof("a look into a fixed list"))
              case "isdigit" | "isnumeric" | "isdecimal" | "ctype_digit" | "is_numeric" |
                  "isDigit" =>
                  Option.when(value && args.exists(on.uses))(Proof("a test for a number"))
              case _ => if value then says(c, on, depth) else None
            end match
        case _ => None

  /** What a function of the project proves of the argument that it says yes to. */
  private def says(call: Call, on: Tracked, depth: Int): Option[Proof] =
    if depth >= 3 || isOperator(call) then return None
    val callees = calleesOf(call).filterNot(_.isExternal)
    val passed  = call.argument.l.filter(a => a.argumentIndex > 0 && on.uses(a))
    callees match
      case List(callee) if passed.sizeIs == 1 =>
          callee.parameter.l.find(p =>
              passed.head.argumentName.fold(p.index == passed.head.argumentIndex)(_ == p.name)
          ).flatMap { parameter =>
            val inner = derived(callee, Set(parameter.name), Set.empty)
            // Each return either says no, or proves the value by itself or by its conditions.
            val proofs = callee.ast.isReturn.l.flatMap { r =>
                r.astChildren.l.headOption match
                  case Some(e: Expression)
                      if !Set("False", "false", "None", "null").contains(e.code) =>
                      val byConditions = conditions(r).collectFirst(Function.unlift(cond =>
                          cond.value.flatMap(proves(cond.root, _, inner, depth + 1))
                      ))
                      Some(proves(e, true, inner, depth + 1).orElse(byConditions))
                  case _ => None
            }
            Option.when(proofs.nonEmpty && proofs.forall(_.isDefined))(proofs.head.get)
                .map(p =>
                    p.copy(why = s"${p.why} in `${callee.name}`")
                )
          }
      case _ => None
    end match
  end says

  // ------------------------------------------------------------------ guards

  /** What an `assert` holds, with its value. In C the macro leaves a `?:` behind. */
  private[handlers] def assertion(c: Call): Option[(Expression, Boolean)] =
      if c.name != "assert" && !c.name.startsWith("<operator>.assert") then None
      else
        argument(c, 1).map(_ -> true).orElse(
          c.ast.isCall.name("<operator>.conditional").l.headOption
              .flatMap(argument(_, 1))
              .map {
                  case e: Call if e.name == "__builtin_expect" =>
                      argument(e, 1).getOrElse(e) -> false
                  case e => e -> false
              }
        )

  /** The text of a call up to the bracket of its arguments. */
  private def head(c: Call): String =
    val code = c.code
    if isAccess(c) then code
    else if !code.endsWith(")") then c.name + "("
    else
      var depth = 0
      var i     = code.length - 1
      while i >= 0 && !(code(i) == '(' && depth == 1) do
        if code(i) == ')' then depth += 1
        else if code(i) == '(' then depth -= 1
        i -= 1
      if i > 0 then code.substring(0, i + 1) else c.name + "("

  private[handlers] def short(code: String): String = code.replaceAll("\\s+", " ").take(120)

  private[handlers] final case class Guard(
    kind: String,
    file: String,
    line: Int,
    code: String,
    calls: List[(String, String, Option[Boolean])],
    proves: Option[String],
    /** Whether what is proven says something about an address only. */
    address: Boolean = false,
    /** Whether the value stands in a text without quotes around it. */
    bare: Boolean = false
  ):
    def json: Json = Json.obj(
      "kind"    -> Json.fromString(kind),
      "file"    -> Json.fromString(file),
      "line"    -> Json.fromInt(line),
      "code"    -> Json.fromString(code),
      "proves"  -> proves.fold(Json.Null)(Json.fromString),
      "address" -> Json.fromBoolean(address),
      "bare"    -> Json.fromBoolean(bare),
      "calls" -> Json.arr(calls.take(MaxEntries).map((head, code, holds) =>
          Json.obj(
            "head"  -> Json.fromString(head),
            "code"  -> Json.fromString(code),
            "holds" -> holds.fold(Json.Null)(Json.fromBoolean)
          )
      )*)
    )
  end Guard

  /** Where a guard was read: the condition or call, the value that the condition has there, and the
    * calls in it with the value that each has.
    */
  private[handlers] final case class Read(
    root: CfgNode,
    holds: Option[Boolean],
    calls: List[(Call, Option[Boolean])]
  )

  private val reads = mutable.Map.empty[Guard, Read]

  /** Whether an access such as `a.startsWith` is only what a call calls. */
  private def isCallee(access: Call): Boolean =
      parent(access).exists {
          case c: Call => c.code.startsWith(access.code + "(")
          case _       => false
      }

  /** Whether `node` is part of what an `if`, a loop or a `?:` decides by. */
  private[handlers] def isInCondition(node: AstNode): Boolean =
      Iterator.iterate(Option(node))(_.flatMap(parent)).takeWhile(_.isDefined).take(100).flatten
          .exists(n =>
              parent(n).exists {
                  case s: ControlStructure => conditionOf(s).contains(n)
                  case c: Call => c.name == "<operator>.conditional" &&
                      argument(c, 1).contains(n)
                  case _ => false
              }
          )

  private def guard(kind: String, cond: Cond, on: Tracked): Option[Guard] =
    val root = cond.root
    Option.when(on.uses(root)) {
        val found = parts(root, cond.value).filter((c, _) =>
            (!isOperator(c) || isAccess(c) && !isCallee(c)) && on.uses(c)
        )
        val calls = found.map((c, holds) => (head(c), short(c.code), holds))
        val proof = cond.value.flatMap(proves(root, _, on))
        val made = Guard(
          kind,
          fileOf(root),
          lineOf(root),
          short(root.code),
          calls.distinct,
          proof.map(_.why),
          proof.exists(_.address)
        )
        reads.getOrElseUpdate(made, Read(root, cond.value, found.distinct))
        made
    }
  end guard

  /** The guards of one node in its method, over what `on` has there. */
  private def guardsOf(node: CfgNode, on: Tracked): List[Guard] =
    if !on.nonEmpty then return Nil
    val controlling = conditions(node).flatMap { cond =>
        if unchanged(cond.root, node, on.names) then guard("condition", cond, on) else None
    }
    val before = node match
      case sink: Call => callsBefore(sink, on)
      case _          => Nil
    controlling ++ before ++ replacements(node, on)

  /** The calls that take the value and happen on every way to `node`, outside of conditions. */
  private def callsBefore(node: Call, on: Tracked): List[Guard] =
      callsOnEveryWay(node).flatMap { c =>
          if !on.uses(c) || isOperator(c) && !c.name.startsWith("<operator>.assert") ||
            inside(c, node) || inside(node, c) || isInCondition(c)
          then None
          else if !unchanged(c, node, on.names) then None
          else if assertion(c).isDefined then
            assertion(c).flatMap((a, value) => guard("condition", Cond(a, Some(value)), on))
          else
            val statement = parent(c).exists(_.isInstanceOf[Block])
            val made = Guard(
              if statement then "statement" else "before",
              fileOf(c),
              lineOf(c),
              short(c.code),
              List((head(c), short(c.code), None)),
              None
            )
            reads.getOrElseUpdate(made, Read(c, None, List(c -> None)))
            Some(made)
      }

  private[handlers] def callsOnEveryWay(node: CfgNode): List[Call] =
      dominating.getOrElseUpdate(
        node,
        dominatorsOf(node).toList.collect { case c: Call => c }.sortBy(c => (lineOf(c), c.code))
      )

  /** `if (!ok(x)) x = "/"`: the value that does not pass the condition is replaced. */
  private def replacements(node: CfgNode, on: Tracked): List[Guard] =
      methodOf(node).toList.flatMap { method =>
        lazy val before = dominatorsOf(node)
        structuresOf(method).filter(_.controlStructureType == "IF").flatMap { s =>
            conditionOf(s).filter(c => on.uses(c) && !inside(node, s) && before(c)).flatMap { c =>
              val branches = s.astChildren.l.filter(_.order > 1)
              def replaces(branch: AstNode): Boolean =
                  branch.ast.isCall.name("<operator>.assignment").l.exists { a =>
                      argument(a, 1).collect { case i: Identifier => i.name }
                          .exists(on.names) && argument(a, 2).exists(!on.uses(_))
                  }
              val first  = branches.find(_.order == 2).exists(replaces)
              val second = branches.find(_.order > 2).exists(replaces)
              Option.when(first != second)(Cond(c, Some(first == false)))
                  .flatMap(guard("replaces", _, on))
            }
        }
      }

  /** `File f = new File(dir, name)` and then a check of `f` before it is used. */
  private def checksAfter(sink: Call): List[Guard] =
      if sink.name != "<init>" then Nil
      else
        argument(sink, 0).collect { case i: Identifier => i.name }.toList.flatMap { made =>
          val on = Tracked(Set(made), Set.empty)
          methodOf(sink).toList.flatMap { method =>
              structuresOf(method).filter(_.controlStructureType == "IF").flatMap { s =>
                  conditionOf(s).filter(c => dominatorsOf(c)(sink)).flatMap { c =>
                    val branches = s.astChildren.l.filter(_.order > 1)
                    val first    = branches.find(_.order == 2).exists(leaves)
                    val second   = branches.find(_.order > 2).exists(leaves)
                    // Where no branch leaves, it only holds for what is done in its body.
                    def usedElsewhere = method.ast.isIdentifier.nameExact(made).l
                        .exists(i => !inside(i, s) && dominatorsOf(i)(c))
                    val value =
                        if first != second then Some(second)
                        else Option.when(!usedElsewhere)(true)
                    guard("after", Cond(c, value), on)
                  }
              }
          }
        }

  // ------------------------------------------------------------------ fixed text

  private val Quote = "^[rRbBuUfF$@]{0,3}(\"\"\"|'''|[\"'`])".r

  private[handlers] def unquote(code: String): String =
      Quote.findPrefixMatchOf(code) match
        case Some(m) => code.drop(m.end).stripSuffix(m.group(1))
        case None    => code.stripPrefix("\"").stripSuffix("\"")

  /** The fixed text that a value starts with. `followed` says that something else comes after it,
    * and `route` that a framework makes the text from the name of a route.
    */
  private final case class Start(text: String, followed: Boolean, route: Boolean = false)

  private def starts(e: AstNode, depth: Int, budget: mutable.Set[AstNode]): List[Start] =
    if depth > MaxDepth || budget.size > MaxSteps then return List(Start("", true))
    budget += e
    e match
      case l: Literal =>
          val text = unquote(l.code)
          val cut  = text.indexWhere(c => c == '{' || c == '%')
          if cut >= 0 then List(Start(text.take(cut), true)) else List(Start(text, false))
      case i: Identifier =>
          val defs = definitionsFor(i)
          if defs.isEmpty then
            parameterArguments(i).map(_.flatMap(starts(_, depth + 1, budget)))
                .getOrElse(List(Start("", true)))
          else
            defs.filter(_.name == "<operator>.assignment").flatMap(argument(_, 2))
                .flatMap(starts(_, depth + 1, budget)).distinct
      case c: Call if RouteCalls(c.name) => List(Start("", false, route = true))
      case c: Call if c.name.startsWith("<operator>.assignment") =>
          argument(c, 2).toList.flatMap(starts(_, depth + 1, budget))
      case c: Call
          if c.name == "<operator>.addition" || c.name == "<operator>.formatString" ||
              c.name == "<operator>.stringExpression" || c.name == "<operator>.encaps" ||
              c.name == "<operator>.concat" || c.name == "encaps" =>
          sequence(c.argument.l, depth, budget)
      case c: Call if c.name == "<operator>.conditional" =>
          c.argument.l.drop(1).flatMap(starts(_, depth + 1, budget)).distinct
      case c: Call if c.name == "<operator>.modulo" || c.name == "format" =>
          argument(c, if c.name == "format" then 0 else 1).toList
              .flatMap(starts(_, depth + 1, budget)).map(_.copy(followed = true))
      case b: Block =>
          b.astChildren.l.lastOption.toList.flatMap(starts(_, depth + 1, budget))
      case _ => List(Start("", true))
    end match
  end starts

  /** The outermost concatenation that `e` is, or is a part of. */
  private def concatenation(e: Expression): Option[Call] =
    def joins(node: AstNode) = node match
      case c: Call => c.name == "<operator>.addition" || c.name == "<operator>.formatString"
      case _       => false
    val outer = Iterator.iterate(e: AstNode)(n =>
        Try(n.astParent).toOption.filter(joins).orNull
    ).takeWhile(_ != null).take(MaxDepth).toList.last
    Some(outer).collect { case c: Call if joins(c) => c }

  /** Whether `text` is the address that a request of a JavaScript or TypeScript file gets. */
  private def isScriptAddress(text: Call): Boolean =
      text.argumentIndex == 1 && Try(text.astParent).toOption.exists {
          case request: Call =>
              RequestNames(request.name) && ScriptFile.matches(request.method.filename)
          case _ => false
      }

  private def sequence(
    pieces: List[Expression],
    depth: Int,
    budget: mutable.Set[AstNode]
  ): List[Start] =
      pieces match
        case Nil => List(Start("", false))
        case first :: rest =>
            starts(first, depth + 1, budget).flatMap { s =>
                if s.followed || s.route then List(s)
                else if rest.isEmpty then List(s)
                else
                  sequence(rest, depth, budget).map(next =>
                      if next.route then next
                      else
                        Start(
                          s.text + next.text,
                          next.followed || rest.exists(!_.isInstanceOf[Literal])
                        )
                  )
            }.distinct.take(8)

  /** The assignments to the name of `i` that can have given it its value, and whether it can also
    * have the value that it had when the method was entered. What `+=` adds to is read too.
    */
  private def reaching(i: Identifier): (List[Call], Boolean) =
      reachingDefinitions.getOrElseUpdate(
        i,
        methodOf(i).fold((Nil: List[Call], true)) { method =>
          val written = definitionsOf(method).collect { case (n, c) if n == i.name => c }.toSet
          if written.isEmpty then (Nil, true)
          else
            val found = mutable.LinkedHashSet.empty[Call]
            val seen  = mutable.Set.empty[CfgNode]
            var entry = false
            var work  = i.cfgPrev.l
            if work.isEmpty then entry = true
            while work.nonEmpty && seen.size < 5000 do
              val node = work.head
              work = work.tail
              if !seen(node) then
                seen += node
                val stops = node match
                  case c: Call if written(c) =>
                      found += c
                      c.name == "<operator>.assignment"
                  case _ => false
                if !stops then
                  val before = node.cfgPrev.l
                  if before.isEmpty || node.isInstanceOf[Method] then entry = true
                  work = before ++ work
            (found.toList, entry)
          end if
        }
      )

  /** The assignments that give the name of `i` a value there, in its method or else in its file. */
  private[handlers] def definitionsFor(i: Identifier): List[Call] =
      methodOf(i).toList.flatMap { method =>
        val (own, _) = reaching(i)
        if own.nonEmpty || method.parameter.name.l.contains(i.name) then own
        else
          fileMethods(fileOf(method)).filter(_ != method).flatMap(definitionsOf).collect {
              case (n, c) if n == i.name => c
          }
      }

  /** Whether a framework gives this parameter its value. Another parameter of the method, such as
    * the request, says nothing about this one. In Python the tags also cover the parameters of
    * helpers next to a request, so there the function has to be handed over by a decorator.
    */
  private def isInput(method: Method, name: String): Boolean =
    val tags = method.start.tag.name.l ++ method.parameter.nameExact(name).tag.name.l
    tags.exists(t => t == "framework-input" || t == "framework-route") &&
    (!fileOf(method).endsWith(".py") || method.annotation.nonEmpty)

  /** The values that the callers give to the parameter that `i` names, when all callers are known.
    */
  private[handlers] def parameterArguments(i: Identifier): Option[List[Expression]] =
      methodOf(i).flatMap { method =>
          // A framework gives a value too that no call in the project shows.
          method.parameter.l.find(_.name == i.name && !isInput(method, i.name)).flatMap { p =>
            val calls = Try(Iterator(method).callIn(using NoResolve).l).getOrElse(Nil)
            val values = calls.map { call =>
                call.argument.l.find(a =>
                    a.argumentName.contains(p.name) ||
                        a.argumentName.isEmpty && a.argumentIndex == p.index
                )
            }
            Option.when(calls.nonEmpty && values.forall(_.isDefined))(values.flatten)
          }
      }

  // ------------------------------------------------------------------ where a value comes from

  /** `None` when a value cannot be told. Else one list of guards for each value that the program
    * does not make itself, so an empty list means that it makes all of them.
    */
  private type Origin = Option[List[List[Guard]]]

  private val Made: Origin = Some(Nil)

  private def both(all: Iterable[Origin]): Origin =
      all.foldLeft(Made)((a, b) => for x <- a; y <- b yield x ++ y)

  private def origin(
    e: AstNode,
    depth: Int,
    seen: Set[AstNode],
    budget: mutable.Set[AstNode]
  ): Origin =
    if depth > MaxDepth || budget.size > MaxSteps || seen(e) then return None
    budget += e
    val here                      = seen + e
    def of(x: AstNode)            = origin(x, depth + 1, here, budget)
    def all(x: Iterable[AstNode]) = both(x.map(of))
    val found: Origin = e match
      case _: Literal | _: TypeRef | _: MethodRef => Made
      case i: Identifier                          => originOfName(i, depth, here, budget)
      case b: Block =>
          if isFixedExpression(b, 0) then Made
          else b.astChildren.l.lastOption.flatMap(of)
      case c: Call => originOfCall(c, depth, here, budget, of, all)
      case _       => None
    // A condition on the way to this very value can hold even where nothing else is known.
    e match
      case x: Expression if found != Made =>
          val on = x match
            case i: Identifier => Tracked(Set(i.name), Set.empty)
            case c: Call       => Tracked(Set.empty, Set(c.code))
            case _             => Tracked(Set.empty, Set.empty)
          val guards = guardsOf(x, on)
          if guards.nonEmpty then Some(List(guards)) else found
      case _ => found
  end origin

  /** Whether an argument of C hands on the memory that `name` stands for. */
  private def handsOn(e: AstNode, name: String): Boolean = e match
    case i: Identifier => i.name == name
    case c: Call =>
        c.name match
          case "<operator>.addressOf" =>
              argument(c, 1).exists {
                  case a: Call if isAccess(a) => argument(a, 1).exists(handsOn(_, name))
                  case other                  => handsOn(other, name)
              }
          case "<operator>.addition" | "<operator>.subtraction" | "<operator>.cast" =>
              c.argument.l.exists(handsOn(_, name))
          case _ => false
    case _ => false

  /** Where the text comes from that functions of C write to the memory of `i`. The graph has no
    * assignment for it. `None` in the list stands for a function that may write anything.
    */
  private def writtenByCalls(i: Identifier, of: AstNode => Origin): List[Origin] =
      methodOf(i).filter(m => CFile.matches(fileOf(m))).toList.flatMap { method =>
          method.ast.isCall.l.filterNot(c => isOperator(c) || inside(i, c)).flatMap { c =>
            val taking = c.argument.l.filter(handsOn(_, i.name)).map(_.argumentIndex)
            if taking.isEmpty || ReadingCalls(c.name) then None
            else
              val copied =
                  CopyCalls.get(c.name).map(at => c.argument.l.filter(_.argumentIndex == at))
              val formatted =
                  FormatCalls.get(c.name).map(at => c.argument.l.filter(_.argumentIndex >= at))
              copied.orElse(formatted) match
                case Some(_) if !taking.contains(1)    => None
                case Some(_) if c.name.startsWith("v") => Some(None)
                case Some(from)                        => Some(both(from.map(of)))
                case None                              => Some(None)
          }
      }

  private def originOfName(
    i: Identifier,
    depth: Int,
    seen: Set[AstNode],
    budget: mutable.Set[AstNode]
  ): Origin =
    val assigned = definitionsFor(i)
    val method   = methodOf(i)
    // A list or an object that something is put into holds more than what it was given.
    val changed = method.exists(_.ast.isCall.l.exists { c =>
        (Set(
          "push",
          "append",
          "add",
          "put",
          "set",
          "update",
          "extend",
          "insert",
          "unshift",
          "splice"
        )
            .contains(c.name) && argument(c, 0).exists(_.code == i.name)) ||
        (c.name.matches(Assignment) && argument(c, 1).exists {
            case a: Call => isAccess(a) && argument(a, 1).exists(_.code == i.name)
            case _       => false
        })
    })
    val parameter = method.exists(_.parameter.name.l.contains(i.name))
    if CFile.matches(fileOf(i)) && NumberType.matches(i.typeFullName) then Made
    else if changed then None
    else
      val written = writtenByCalls(i, origin(_, depth + 1, seen, budget))
      val values: List[Origin] = assigned.map { c =>
          if c.name == "<operator>.assignment" then
            argument(c, 2).flatMap(origin(_, depth + 1, seen, budget))
          else if c.name == "<operator>.assignmentPlus" then
            argument(c, 2).flatMap(added =>
              val start = starts(added, depth, mutable.Set.empty[AstNode])
              // What comes after a `?` is in the query of an address.
              if start.nonEmpty && start.forall(s => s.text.matches("(?s)^[?#&].*")) then
                Some(List(List(Guard(
                  "start",
                  fileOf(c),
                  lineOf(c),
                  short(c.code),
                  Nil,
                  Some("text that only goes into the query"),
                  address = true
                ))))
              else origin(added, depth + 1, seen, budget)
            )
          else None
      }
      val passed: List[Origin] =
          if !parameter || !reaching(i)._2 then Nil
          else
            parameterArguments(i).fold(List[Origin](None))(
              _.map(origin(_, depth + 1, seen, budget))
            )
      val all = values ++ passed ++ written
      if all.isEmpty then None else both(all)
    end if
  end originOfName

  private def originOfCall(
    c: Call,
    depth: Int,
    seen: Set[AstNode],
    budget: mutable.Set[AstNode],
    of: AstNode => Origin,
    all: Iterable[AstNode] => Origin
  ): Origin =
    def pieces(e: Expression): List[Expression] = e match
      case x: Call if x.name == c.name && x.argument.size > 1 => x.argument.l.flatMap(pieces)
      case other                                              => List(other)
    c.name match
      case "<operator>.addition" | "<operator>.formatString" | "<operator>.stringExpression" |
          "<operator>.encaps" | "encaps" | "<operator>.concat" | "<operator>.logicalOr" |
          "<operator>.elvis" | "<operator>.nullCoalesce" | "<operator>.modulo" =>
          val start = starts(c, depth, mutable.Set.empty[AstNode])
          if start.nonEmpty && start.forall(s => fixedStart(s)) then
            Some(List(List(Guard(
              "start",
              fileOf(c),
              lineOf(c),
              short(c.code),
              Nil,
              Some("a fixed start of the address"),
              address = true
            ))))
          else
            val parts = pieces(c)
            both(parts.zipWithIndex.map { (part, at) =>
              val bare = !part.isInstanceOf[Literal] && parts.lift(at - 1).exists {
                  case before: Literal => !unquote(before.code).matches("(?s).*['\"%]")
                  case _               => false
              }
              val made = of(part)
              if bare then made.map(_.map(_.map(_.copy(bare = true)))) else made
            })
          end if
      case "<operator>.conditional" => all(c.argument.l.drop(1))
      case "<operator>.cast" =>
          if c.code.matches("(?s)^\\(\\s*(int|integer|float|long|bool)\\s*\\).*") then Made
          else argument(c, 2).flatMap(of)
      case "<operator>.await"      => c.argument.l.headOption.flatMap(of)
      case "<operator>.assignment" => argument(c, 2).flatMap(of)
      case "<operator>.indexAccess" | "<operator>.fieldAccess" =>
          Option.when(argument(c, 1).exists(isFixedTable))(Nil)
      case "get" | "getOrDefault" if argument(c, 0).exists(isFixedTable) =>
          all(c.argument.l.filter(_.argumentIndex > 1))
      case name if NumberCalls(name) && isLibrary(c) => Made
      // A digest written in hexadecimal digits holds nothing that ends a text.
      case "md5" | "sha1" | "crc32" | "bin2hex" if c.argument.size == 1 && isLibrary(c) => Made
      case name if RouteCalls(name) =>
          Some(List(List(Guard(
            "route",
            fileOf(c),
            lineOf(c),
            short(c.code),
            Nil,
            Some("the address of a route"),
            address = true
          ))))
      case _ =>
          val callees = calleesOf(c)
          if callees.isEmpty || callees.exists(_.isExternal) then
            // A value that a library makes is known only by the call that makes it, which a rule
            // can name as one that makes a value safe.
            Option.when(!isOperator(c))(List(List(Guard(
              "replaces",
              fileOf(c),
              lineOf(c),
              short(c.code),
              List((head(c), short(c.code), Some(true))),
              None
            ))))
          else
            val returns = callees.flatMap(_.ast.isReturn.l)
            if returns.isEmpty then None
            else
              both(returns.map(r =>
                  r.astChildren.l.headOption match
                    case Some(value) => of(value)
                    case None        => Made
              ))
          end if
    end match
  end originOfCall

  private def fixedStart(s: Start): Boolean =
      s.route ||
          s.text.matches("(?s)^(https?://[\\w.-]+(:\\d+)?/|(redirect:)?/\\w|~/\\w).*") && s.followed

  // ------------------------------------------------------------------ one path

  /** The outermost expression that `node` is part of. */
  private def statementOf(node: AstNode): AstNode =
      Iterator.iterate(Option(node))(_.flatMap(parent).filter {
          case _: Block | _: Method | _: ControlStructure => false
          case _                                          => true
      }).takeWhile(_.isDefined).take(100).toList.flatten.last

  /** The fixed texts in an expression, and in what gives its names a value. */
  private def literals(node: AstNode, depth: Int, found: mutable.LinkedHashSet[String]): Unit =
      if found.size < 200 then
        node.ast.foreach {
            case l: Literal => found += l.code.take(2000)
            case i: Identifier if depth < 3 =>
                definitionsFor(i).filterNot(a => inside(node, a)).flatMap(argument(_, 2))
                    .foreach(literals(_, depth + 1, found))
            case _ =>
        }

  /** The code of a call. A dictionary of Python is taken apart into statements, so its braces are
    * put back.
    */
  private[handlers] def asWritten(call: Call): String =
      call.argument.l.collect { case b: Block => b }.foldLeft(call.code) { (code, block) =>
        val entries = block.astChildren.l.collect {
            case c: Call if c.name == "<operator>.assignment" => c.code
        }
        if entries.isEmpty || block.code.isEmpty then code
        else code.replace(block.code, "{ " + entries.mkString(", ") + " }")
      }

  /** The places where a path passes: the sink, and each step in another statement. */
  private def places(elements: List[AstNode], sink: Option[Call]): List[CfgNode] =
      elements.collect {
          case c: CfgNode
              if !c.isInstanceOf[MethodParameterIn] && !c.isInstanceOf[Method] &&
                  !c.isInstanceOf[MethodReturn] && (sink.contains(c) || !isInCondition(c)) => c
      }.distinct

  private val found = mutable.Map.empty[Path, List[(Guard, CfgNode)]]

  /** The guards of a path, each with the place on the path that it is a guard of. */
  private def guardsAt(path: Path): List[(Guard, CfgNode)] =
      found.getOrElseUpdate(
        path, {
            val sink = path.elements.lastOption.collect { case c: Call => c }
            val on   = tracked(path.elements)
            def onIn(node: CfgNode): Tracked =
                methodOf(node).flatMap(on.get).getOrElse(Tracked(Set.empty, Set.empty))
            val on_way = places(path.elements, sink)
                .flatMap(n => guardsOf(n, onIn(n)).map(_ -> n))
            val after = sink.toList.flatMap(s => checksAfter(s).map(_ -> s))
            (on_way ++ after).distinctBy(_._1).take(MaxEntries)
        }
      )

  /** The guards of a path with where each was read and what on the path it guards. */
  private[handlers] def checksOf(path: Path): List[(Guard, Read, CfgNode)] =
      guardsAt(path).flatMap((g, at) => reads.get(g).map((g, _, at)))

  /** The code of a call on one line, without the names that the frontend made up in it. */
  private[handlers] def shownCode(c: Call, max: Int = 400): String =
      SourceText.line(wholeCode(c, 0), max)

  /** The code of a call with what was assigned to a name that stands for its object, such as `tmp0
    * \= Order.objects` before `tmp0.filter(..)`.
    */
  private def wholeCode(c: Call, depth: Int): String =
    val read     = SourceText.readable(c.code)
    val receiver = argument(c, 0).orElse(Option.when(isAccess(c))(argument(c, 1)).flatten)
    receiver match
      case Some(i: Identifier)
          if depth < 6 && isTemporary(i.name) && read.startsWith(i.name + ".") =>
          val assigned = definitionsFor(i).flatMap(argument(_, 2)).headOption.map {
              case made: Call => wholeCode(made, depth + 1)
              case other      => SourceText.readable(other.code)
          }
          assigned.fold(read)(_ + read.drop(i.name.length))
      case _ =>
          if read.matches("(?s).*\\b_?tmp_?\\d+\\b.*") then asWritten(c) else read

  def facts(path: Path): Json =
    val elements = path.elements
    val sink     = elements.lastOption.collect { case c: Call => c }
    val nodes    = places(elements, sink)
    val guards   = guardsAt(path).map(_._1)

    val passed = elements.dropRight(1).collect {
        case c: Call if !isOperator(c) || c.name == "<operator>.cast" => c
    }.distinct.take(MaxEntries)

    val written = mutable.LinkedHashSet.empty[String]
    nodes.foreach(n => literals(statementOf(n), 0, written))

    val values  = sink.toList.flatMap(_.argument.l).filter(_.argumentIndex != 0)
    val entered = FlowHandler.sinkArgument(path)
    val carrying = sink.toList.flatMap(_.argument.l).filter(a =>
        entered.fold(a.argumentIndex > 0)((at, name) =>
            if name.isDefined then a.argumentName == name else a.argumentIndex == at
        )
    )
    // A returned concatenation is itself what reaches the outside. A sink can also be one part of
    // a concatenation, such as the id in `fetch("https://host/items/" + id)`: what the whole text
    // starts with says whether that part chooses the host.
    // Where the sink is a call that takes the value, the text around the call, such as what is made
    // of its answer, says nothing about what the call gets. In JavaScript the engine also tags a
    // call that only makes a part of an address, such as `encodeURIComponent(id)`.
    val joined = elements.lastOption.collect { case e: Expression => e }.flatMap {
        // A call that makes a request takes its own address, whatever is made of its answer.
        case c: Call if !isOperator(c) =>
            concatenation(c).filter(t => !RequestNames(c.name) && isScriptAddress(t))
        case e => concatenation(e)
    }
    val argumentStarts = joined.fold(carrying)(List(_))
        .flatMap(starts(_, 0, mutable.Set.empty[AstNode])).distinct
    val pathStarts = elements.dropRight(1).collect {
        case c: Call if c.name == "<operator>.addition" || c.name == "<operator>.formatString" => c
    }.distinct.flatMap(starts(_, 0, mutable.Set.empty[AstNode])).filter(fixedStart)

    // `fn(user)`, where `fn` is what a call such as a template compiler returned.
    val makers = sink.toList.flatMap(_.argument.l).flatMap(_.ast.isCall.l)
        .filterNot(isOperator).flatMap(c =>
            methodOf(c).toList.flatMap(definitionsOf).collect {
                case (name, a) if name == c.name => a
            }
        ).flatMap(argument(_, 2)).map(_.code.take(400)).distinct.take(MaxEntries)

    // Only values that are not written out say whether the program makes all of them.
    // The arguments that the value enters are asked about, when the path says which they are.
    val meant   = if entered.isDefined && carrying.nonEmpty then carrying else values
    val carried = meant.filterNot(_.isInstanceOf[Literal])
    val made: Origin =
        if sink.isEmpty || carried.isEmpty || entered.exists(_._1 == 0) then None
        else
          val budget = mutable.Set.empty[AstNode]
          both(meant.map(origin(_, 0, Set.empty, budget)))

    val settings =
        if settingWords.isEmpty then Nil
        else
          // What is set on the way to the sink, when the file or an object of it is set up, and in
          // a function of the project that the way calls.
          val onWay = nodes.flatMap(callsOnEveryWay) ++ sink.toList.flatMap(_.ast.isCall.l)
          val setUp = sink.toList.flatMap(s => fileMethods(fileOf(s)))
              .filter(m => SetUpMethods(m.name))
              // The body of a module holds its functions, which set up nothing here.
              .flatMap(m => m.ast.isCall.l.filter(methodOf(_).contains(m)))
          val helpers = onWay.filterNot(isOperator)
              .flatMap(calleesOf)
              .filterNot(_.isExternal).distinct.flatMap(_.ast.isCall.l)
          val places = onWay ++ setUp ++ helpers
          // Python writes a named argument with spaces around its `=`.
          places.distinct.map(c => c -> c.code.replace(" = ", "="))
              .filter((_, code) => settingWords.exists(code.contains(_)))
              .map((c, code) => (fileOf(c), lineOf(c), code.take(400))).distinct.take(MaxEntries)

    val source = elements.headOption.map { first =>
      val method = first match
        case p: MethodParameterIn => Try(Option(p.method)).toOption.flatten
        case c: CfgNode           => methodOf(c)
        case _                    => None
      Json.obj(
        "parameter" -> Json.fromBoolean(first.isInstanceOf[MethodParameterIn]),
        "annotations" -> Json.arr(
          method.toList.flatMap(_.annotation.code.l).map(Json.fromString)*
        ),
        "signature" -> Json.fromString(
          method.map(_.parameter.code.l.mkString(", ")).getOrElse("")
        )
      )
    }

    def startsJson(all: List[Start]) = Json.arr(all.take(MaxEntries).map(s =>
        Json.obj(
          "text"     -> Json.fromString(s.text.take(400)),
          "followed" -> Json.fromBoolean(s.followed),
          "route"    -> Json.fromBoolean(s.route)
        )
    )*)

    Json.obj(
      "guards" -> Json.arr(guards.map(_.json)*),
      "calls" -> Json.arr(passed.map(c =>
          Json.obj(
            "head" -> Json.fromString(head(c)),
            "code" -> Json.fromString(short(c.code)),
            "file" -> Json.fromString(fileOf(c)),
            "line" -> Json.fromInt(lineOf(c))
          )
      )*),
      "sink" -> sink.fold(Json.Null)(s =>
          Json.obj(
            "code" -> Json.fromString(asWritten(s).take(2000)),
            "arguments" -> Json.arr(values.map(a =>
                Json.obj(
                  "index" -> Json.fromInt(a.argumentIndex),
                  "name"  -> a.argumentName.fold(Json.Null)(Json.fromString),
                  "code"  -> Json.fromString(a.code.take(2000))
                )
            )*)
          )
      ),
      "literals"   -> Json.arr(written.toList.map(Json.fromString)*),
      "makers"     -> Json.arr(makers.map(Json.fromString)*),
      "starts"     -> startsJson(argumentStarts),
      "pathStarts" -> startsJson(pathStarts),
      "origin" -> made.fold(Json.Null)(leaves =>
          Json.arr(leaves.take(MaxEntries).map(g => Json.arr(g.map(_.json)*))*)
      ),
      "settings" -> Json.arr(settings.map((file, line, code) =>
          Json.obj(
            "file" -> Json.fromString(file),
            "line" -> Json.fromInt(line),
            "code" -> Json.fromString(code)
          )
      )*),
      "source" -> source.getOrElse(Json.Null)
    )
  end facts
end Guards
