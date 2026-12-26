package io.appthreat.chennai.engine.handlers

import io.shiftleft.codepropertygraph.Cpg
import io.shiftleft.codepropertygraph.generated.nodes.*
import io.shiftleft.semanticcpg.language.*

/** Whether a check comes before a use of memory in C, by the control flow of its function. */
final class MemoryGuards(cpg: Cpg, guards: Guards):
  import guards.*

  private def squeezed(code: String): String = code.filterNot(_.isWhitespace)

  private def sameFile(node: AstNode, file: String): Boolean =
    val own = fileOf(node)
    own == file || own.endsWith("/" + file) || file.endsWith("/" + own)

  private def callsAt(file: String, line: Int): List[Call] =
      cpg.call.lineNumber(line).l.filter(sameFile(_, file))

  /** The line of the check that rules out the memory error of one record. `name` is the value that
    * the record is about.
    */
  def memory(kind: String, file: String, line: Int, name: String): Option[Int] = kind match
    case "null"      => notNull(file, line, name)
    case "allocated" => allocated(file, line, name)
    case "overflow"  => overflowChecked(file, line, name)
    case "range"     => rangeChecked(file, line, name)
    case _           => None

  private val NullWords = Set("NULL", "nullptr", "0")

  private def isNull(e: Expression): Boolean =
      NullWords(e.code) || e.code.replaceAll("\\s", "").matches("\\(*\\(void\\*\\)0\\)*")

  /** Whether `name` is not NULL where a condition has the value `value`. */
  private def saysSet(node: Expression, value: Boolean, name: String): Boolean = node match
    case i: Identifier => value && i.name == name
    case c: Call =>
        val args = c.argument.l
        c.name match
          case "<operator>.logicalNot" => args.headOption.exists(saysSet(_, !value, name))
          case "<operator>.logicalAnd" =>
              if value then args.exists(saysSet(_, true, name))
              else args.forall(saysSet(_, false, name))
          case "<operator>.logicalOr" =>
              if value then args.forall(saysSet(_, true, name))
              else args.exists(saysSet(_, false, name))
          case "<operator>.equals" | "<operator>.notEquals" =>
              val other = args.filterNot(_.code == name)
              other.sizeIs == 1 && args.sizeIs == 2 && isNull(other.head) &&
              value == (c.name == "<operator>.notEquals")
          case "<operator>.assignment" =>
              // `if ((p = malloc(n)) == NULL)` and `if ((p = next))`.
              value && args.headOption.exists(_.code == name)
          case _ => value && c.code == name
    case _ => false

  /** `(p = f()) != NULL` compares `p`. */
  private def assignedIn(node: Expression, value: Boolean, name: String): Boolean = node match
    case c: Call if c.name == "<operator>.equals" || c.name == "<operator>.notEquals" =>
        val args = c.argument.l
        args.sizeIs == 2 && args.exists {
            case a: Call =>
                a.name == "<operator>.assignment" && argument(a, 1).exists(_.code == name)
            case _ => false
        } && args.exists(isNull) && value == (c.name == "<operator>.notEquals")
    case c: Call if c.name == "<operator>.logicalNot" =>
        c.argument.l.headOption.exists(assignedIn(_, !value, name))
    case _ => false

  private def setBefore(use: CfgNode, name: String): Option[Int] =
    val byCondition = conditions(use).collectFirst {
        case Cond(root, Some(value))
            if (saysSet(root, value, name) || assignedIn(root, value, name)) &&
                unchanged(root, use, Set(name)) => lineOf(root)
    }
    byCondition.orElse(callsOnEveryWay(use).collectFirst {
        case c
            if assertion(c).exists((e, value) => saysSet(e, value, name)) &&
                !inside(use, c) && unchanged(c, use, Set(name)) => lineOf(c)
    })

  private def notNull(file: String, line: Int, name: String): Option[Int] =
    val uses = cpg.identifier.nameExact(name).lineNumber(line).l.filter(sameFile(_, file))
    // The names that the line only compares or assigns are no uses of the pointer.
    val dereferenced = uses.filter(i =>
        parent(i).exists {
            case c: Call =>
                !c.name.matches("<operator>\\.(assignment|equals|notEquals|logical.*)")
            case _ => false
        }
    )
    // A line that only compares the pointer with NULL is no use of it, unless it also gives it a
    // value, which then has not been compared.
    val assigned = uses.exists(i =>
        parent(i).exists {
            case c: Call => c.name == "<operator>.assignment" && argument(c, 1).contains(i)
            case _       => false
        }
    )
    val compared = uses.flatMap(i =>
        parent(i).collect {
            case c: Call
                if saysSet(c, true, name) && c.name != "<operator>.assignment" ||
                    saysSet(c, false, name) => lineOf(c)
        }
    )
    // `while ((p = f()) != NULL)` gives the value and compares it, so every use is behind that.
    val guarding = uses.flatMap(i =>
        parent(i).collect { case a: Call if a.name == "<operator>.assignment" => a }
            .flatMap(parent).collect { case c: Call if assignedIn(c, true, name) => c }
            .filter(c =>
                parent(c).exists {
                    case s: ControlStructure => Set("IF", "WHILE")(s.controlStructureType) &&
                        conditionOf(s).contains(c)
                    case _ => false
                }
            ).map(lineOf)
    )
    if dereferenced.isEmpty && !assigned && compared.nonEmpty then compared.headOption
    else if dereferenced.isEmpty && guarding.nonEmpty then guarding.headOption
    else
      val meant = if dereferenced.nonEmpty then dereferenced else uses
      val found = meant.map { use =>
          setBefore(use, name).orElse {
              // `argv = grown;` after a check of `grown`.
              methodOf(use).flatMap { method =>
                val earlier = definitionsOf(method).collect {
                    case (n, a) if n == name && dominatorsOf(use)(a) => a
                }.sortBy(lineOf)
                earlier.lastOption.flatMap(a =>
                    argument(a, 2).collect { case other: Identifier => other.name }
                        .flatMap(setBefore(a, _))
                )
              }
          }
      }
      Option.when(found.nonEmpty && found.forall(_.isDefined))(found.flatten.head)
    end if
  end notNull

  private def allocated(file: String, line: Int, length: String): Option[Int] =
      callsAt(file, line).filter(c => c.name == "memcpy" || c.name == "memmove").flatMap { copy =>
        val dest = argument(copy, 1).map(_.code)
        val size = argument(copy, 3).map(a => squeezed(a.code))
        dest.filter(_ => size.contains(squeezed(length))).flatMap { dest =>
          val base  = dest.takeWhile(c => c != '-' && c != '.')
          val meant = squeezed(length)
          methodOf(copy).toList.flatMap(definitionsOf).collect {
              case (_, a) if argument(a, 1).exists(_.code == dest) => a
          }.filter { a =>
              argument(a, 2).exists { value =>
                  value.ast.isCall.name(".*(malloc|realloc)").l.exists(m =>
                      m.argument.l.lastOption.exists { n =>
                        val text = squeezed(n.code)
                        text == meant || text.matches(
                          java.util.regex.Pattern.quote(meant) + "\\+\\d+"
                        ) || text.matches("\\d+\\+" + java.util.regex.Pattern.quote(meant))
                      }
                  )
              } && dominatorsOf(copy)(a) && unchanged(a, copy, Set(length, dest, base))
          }.map(lineOf).headOption
        }
      }.headOption

  /** The conditions that are false where the calls of a line are reached. */
  private def falseBefore(file: String, line: Int): List[(Expression, Call)] =
      callsAt(file, line).flatMap(use =>
          conditions(use).collect { case Cond(root, Some(false)) => root -> use }
      )

  private def isSize(use: CfgNode, name: String): Boolean =
      methodOf(use).exists(m =>
          (m.parameter.l.map(p => p.name -> p.typeFullName) ++
              m.local.l.map(l => l.name -> l.typeFullName))
              .exists((n, t) => n == name && t == "size_t")
      )

  private def either(node: Expression): List[Expression] = node match
    case c: Call if c.name == "<operator>.logicalOr" => c.argument.l.flatMap(either)
    case other                                       => List(other)

  private def overflowChecked(file: String, line: Int, sum: String): Option[Int] =
    val meant = squeezed(sum)
    val terms = meant.split('+').toList
    val names = terms.filterNot(_.headOption.exists(_.isDigit))
    if terms.sizeIs < 2 || names.size > 2 || !terms.forall(_.matches("\\w+")) then None
    else
      val wanted = names.map(n => s"$meant<=$n").toSet
      falseBefore(file, line).collectFirst {
          case (root, use)
              if either(root).exists(c => wanted(squeezed(c.code))) &&
                  names.exists(isSize(use, _)) && unchanged(root, use, names.toSet) =>
              lineOf(root)
      }

  private def rangeChecked(file: String, line: Int, cast: String): Option[Int] =
    val found =
        "^\\((int|long|ssize_t|int32_t|int64_t)\\)(\\w+)$".r.findFirstMatchIn(squeezed(cast))
    found.flatMap { m =>
      val (kind, name) = (m.group(1), m.group(2))
      val limit = Map(
        "int"     -> "INT_MAX",
        "long"    -> "LONG_MAX",
        "ssize_t" -> "SSIZE_MAX",
        "int32_t" -> "INT32_MAX",
        "int64_t" -> "INT64_MAX"
      )(kind)
      val wanted = Set(s"$name>$limit", s"$name>(size_t)$limit", s"$name>=$limit")
      falseBefore(file, line).collectFirst {
          case (root, use)
              if either(root).exists(c => wanted(squeezed(c.code))) && isSize(use, name) &&
                  unchanged(root, use, Set(name)) => lineOf(root)
      }
    }
  end rangeChecked
end MemoryGuards
