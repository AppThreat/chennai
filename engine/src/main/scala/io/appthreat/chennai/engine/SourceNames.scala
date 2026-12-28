package io.appthreat.chennai.engine

import io.shiftleft.codepropertygraph.Cpg
import io.shiftleft.codepropertygraph.generated.PropertyNames
import io.shiftleft.semanticcpg.language.*
import overflowdb.{BatchedUpdate, Node}

import java.nio.file.attribute.BasicFileAttributes
import java.nio.file.{FileVisitResult, Files, Path, Paths, SimpleFileVisitor}
import scala.collection.mutable
import scala.util.Try

/** Names the Scala files of a project in an atom that was made from its compiled classes.
  *
  * atom reads Scala from class files, which it unpacks into a temporary folder that is gone
  * afterwards. The lines in such an atom are those of the source, so with the name of the source
  * file a place can be read, and it is seen to be in the project and not in a dependency.
  *
  * An atom of a package, such as a jar, has no sources. Its classes are named as in the package.
  */
object SourceNames:

  private val ClassFile = """.*[/\\]jimple2cpg-\d+[/\\](.+)\.class""".r
  private val Package   = """(?i).*\.(?:jar|war|ear|aar)""".r
  private val Definition =
      """(?m)^[ \t]*(?:[a-z]+(?:\[\w+\])?[ \t]+)*(?:class|object|trait|enum)[ \t]+(\w+)""".r
  private val NoSources = Set("target", "node_modules")

  /** Replace the names of class files in `cpg` by those of the files below `root` they come from. A
    * class whose file is not known keeps its name.
    */
  def restore(cpg: Cpg, root: String): Unit =
    val named: List[(Node, String, String)] =
        cpg.file.map(n => (n, PropertyNames.NAME, n.name)).l ++
            cpg.method.map(n => (n, PropertyNames.FILENAME, n.filename)).l ++
            cpg.typeDecl.map(n => (n, PropertyNames.FILENAME, n.filename)).l ++
            cpg.namespaceBlock.map(n => (n, PropertyNames.FILENAME, n.filename)).l
    val compiled = named.collect { case (node, key, ClassFile(name)) => (node, key, name) }
    if compiled.nonEmpty then
      val names = compiled.map(_._3).distinct
      val sourceOf =
          if cpg.metaData.root.l.exists(Package.matches) then
            names.map(name => name -> s"${name.replace('\\', '/')}.class").toMap
          else
            val sources = scalaFiles(Paths.get(root))
            names.flatMap(name => source(name, sources).map(name -> _)).toMap
      val diff = BatchedUpdate.DiffGraphBuilder()
      for
        (node, key, name) <- compiled
        file              <- sourceOf.get(name)
      do diff.setNodeProperty(node, key, file)
      BatchedUpdate.applyDiff(cpg.graph, diff)
  end restore

  /** The file of `sources`, a map of names to what they define, that the class `name` such as
    * `shop/Orders$.class` without its ending comes from.
    */
  private[engine] def source(name: String, sources: Map[String, Set[String]]): Option[String] =
    val path    = name.replace('\\', '/')
    val folder  = path.take(path.lastIndexOf('/') + 1)
    val simple  = path.drop(folder.length)
    val outer   = simple.indexOf('$', 1) match
      case -1 => simple
      case at => simple.take(at)
    def only(files: Iterable[String]): Option[String] =
        Option.when(files.size == 1)(files.head)
    val file = s"$outer.scala"
    only(sources.keys.filter(s => s"/$s".endsWith(s"/$folder$file")))
        .orElse(only(sources.collect { case (s, defined) if defined(outer) => s }))
        .orElse(only(sources.keys.filter(s => s"/$s".endsWith(s"/$file"))))

  /** The Scala files below `root`, relative to it and with `/`, and the types each defines. */
  private def scalaFiles(root: Path): Map[String, Set[String]] =
    val found = mutable.Map.empty[String, Set[String]]
    val visitor = new SimpleFileVisitor[Path]:
      override def preVisitDirectory(dir: Path, attrs: BasicFileAttributes): FileVisitResult =
        val name = dir.getFileName.toString
        if dir != root && (name.startsWith(".") || NoSources(name)) then
          FileVisitResult.SKIP_SUBTREE
        else FileVisitResult.CONTINUE
      override def visitFile(file: Path, attrs: BasicFileAttributes): FileVisitResult =
        if attrs.isRegularFile && file.toString.endsWith(".scala") then
          val text = Try(Files.readString(file)).getOrElse("")
          found(root.relativize(file).toString.replace('\\', '/')) =
              Definition.findAllMatchIn(text).map(_.group(1)).toSet
        FileVisitResult.CONTINUE
      override def visitFileFailed(file: Path, e: java.io.IOException): FileVisitResult =
          FileVisitResult.CONTINUE
    Try(Files.walkFileTree(root, visitor))
    found.toMap
end SourceNames
