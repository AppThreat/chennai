package io.appthreat.chennai.engine.handlers

import io.circe.Json
import io.shiftleft.codepropertygraph.Cpg
import io.shiftleft.codepropertygraph.generated.nodes.*
import io.shiftleft.semanticcpg.language.*

import java.nio.file.{Files, Path, Paths}
import scala.collection.mutable
import scala.jdk.CollectionConverters.*
import scala.util.Try

/** The code of a project as a reader knows it: the text of a function from its file, and the text
  * of an expression without the names that the frontend made up for it.
  */
final class SourceText(cpg: Cpg, sourceRoot: Option[String], atomPath: Option[String]):

  /** The most characters of the text of one function. */
  private val MaxDefinition = 4000

  private lazy val roots: List[Path] =
    val atomDirs = atomPath.toList.flatMap { p =>
        Iterator.iterate(Option(Paths.get(p).toAbsolutePath.getParent))(
          _.flatMap(d => Option(d.getParent))
        ).take(3).toList.flatten
    }
    val named = sourceRoot.toList ++ cpg.metaData.root.l.filter(_.nonEmpty)
    named.flatMap(r => Try(Paths.get(r)).toOption) ++ atomDirs

  private val files = mutable.Map.empty[String, Option[Vector[String]]]

  private def lines(file: String): Option[Vector[String]] =
      files.getOrElseUpdate(
        file,
        Try(Paths.get(file)).toOption.filter(_ => file.nonEmpty).flatMap { p =>
          val candidates = if p.isAbsolute then List(p) else roots.map(_.resolve(p))
          candidates.find(Files.isRegularFile(_))
              .flatMap(f => Try(Files.readAllLines(f).asScala.toVector).toOption)
        }
      )

  /** `{name, file, line, endLine, code, truncated}` of a function of the project, else `null`. */
  def definition(method: Option[Method]): Json =
      method.filter(m => !m.isExternal).fold(Json.Null) { m =>
        val file  = m.filename
        val line  = m.lineNumber.map(_.toInt).getOrElse(0)
        val end   = m.lineNumberEnd.map(_.toInt).getOrElse(line)
        val read  = lines(file).filter(_ => line > 0).map(_.slice(line - 1, end).mkString("\n"))
        val whole = read.filter(_.nonEmpty).getOrElse(if m.code == "<empty>" then "" else m.code)
        Json.obj(
          "name"      -> Json.fromString(m.name),
          "file"      -> Json.fromString(file),
          "line"      -> Json.fromInt(line),
          "endLine"   -> Json.fromInt(end),
          "code"      -> Json.fromString(whole.take(MaxDefinition)),
          "truncated" -> Json.fromBoolean(whole.length > MaxDefinition)
        )
      }
end SourceText

object SourceText:

  private val Lowered = """(tmp\d+) = ([^\n]+)\n\1(?=\.)""".r

  /** `tmp2 = os.path\ntmp2.join(a)`, which the Python frontend makes, is `os.path.join(a)`. */
  def readable(code: String): String =
    var text  = code
    var again = text.contains("tmp")
    var round = 0
    while again && round < 8 do
      val next = Lowered.replaceAllIn(
        text,
        m => java.util.regex.Matcher.quoteReplacement(m.group(2))
      )
      again = next != text
      text = next
      round += 1
    text

  /** The readable text of an expression on one line. */
  def line(code: String, max: Int = 400): String =
      readable(code).replaceAll("\\s+", " ").trim.take(max)
end SourceText
