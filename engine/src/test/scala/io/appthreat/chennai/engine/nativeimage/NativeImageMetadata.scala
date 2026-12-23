package io.appthreat.chennai.engine.nativeimage

import io.circe.{Json, JsonObject, Printer}
import io.circe.parser.parse

import java.nio.file.{Files, Path, Paths}
import scala.jdk.CollectionConverters.*
import scala.util.Try

/** One `reflection` entry of a `reachability-metadata.json`. `condition` is the type whose
  * initialization makes the entry apply, so a registration for a class the engine never reaches
  * costs nothing in the image.
  */
final case class Entry(
  typeName: String,
  condition: Option[String] = None,
  flags: Set[String] = Set.empty,
  fields: Set[String] = Set.empty,
  methods: Set[(String, List[String])] = Set.empty
):
  def merge(o: Entry): Entry =
      copy(flags = flags ++ o.flags, fields = fields ++ o.fields, methods = methods ++ o.methods)

  def toJson: Json =
    val parts = List(
      condition.map(c => "condition" -> Json.obj("typeReached" -> Json.fromString(c))),
      Some("type" -> Json.fromString(typeName))
    ).flatten ++ Entry.FlagOrder.filter(flags).map(_ -> Json.True) ++
        Option.when(fields.nonEmpty)(
          "fields" -> Json.fromValues(fields.toList.sorted.map(f =>
              Json.obj("name" -> Json.fromString(f))
          ))
        ) ++ Option.when(methods.nonEmpty)(
          "methods" -> Json.fromValues(methods.toList.sortBy(m => (m._1, m._2.mkString(","))).map {
              (n, ps) =>
                  Json.obj(
                    "name"           -> Json.fromString(n),
                    "parameterTypes" -> Json.fromValues(ps.map(Json.fromString))
                  )
          })
        )
    Json.fromJsonObject(JsonObject.fromIterable(parts))
end Entry

object Entry:
  val FlagOrder: List[String] = List(
    "allDeclaredConstructors",
    "allPublicConstructors",
    "allDeclaredMethods",
    "allPublicMethods",
    "allDeclaredFields",
    "allPublicFields"
  )
  private val Known = FlagOrder.toSet ++ Set("type", "condition", "fields", "methods")

  /** The entry of a traced `reflection` array, or None for the shapes the generator leaves alone:
    * proxies, JNI entries and anything with a key it does not know.
    */
  def fromJson(json: Json): Option[Entry] =
    val c = json.hcursor
    for
      obj  <- json.asObject
      name <- c.get[String]("type").toOption
      if obj.keys.forall(Known)
    yield Entry(
      name,
      c.downField("condition").get[String]("typeReached").toOption,
      FlagOrder.filter(f => c.get[Boolean](f).contains(true)).toSet,
      c.downField("fields").as[List[Json]].toOption.getOrElse(Nil)
          .flatMap(_.hcursor.get[String]("name").toOption).toSet,
      c.downField("methods").as[List[Json]].toOption.getOrElse(Nil).flatMap(m =>
          m.hcursor.get[String]("name").toOption.map(n =>
              n -> m.hcursor.get[List[String]]("parameterTypes").getOrElse(Nil)
          )
      ).toSet
    )
end Entry

/** Which classes of the classpath need what, and why. Each rule names the library code that reaches
  * a class by name or by member name, so the rule can be checked against an upgrade.
  */
sealed trait Rule:
  def library: String
  def evidence: String
  def entries(index: ClassIndex): List[Entry]

/** Every class below `root`, found from the class hierarchy. `concreteFlags` apply only to classes
  * that can be instantiated. With `conditional` the entry applies once the class itself has been
  * initialized, which suits a lookup on an instance or inside the class's own initializer.
  * `reachedBy` names the class that looks the selected classes up by name instead: a class that
  * `Class.forName` finds has not been reached at the moment of the lookup, so the registration has
  * to depend on the class that does the looking.
  */
final case class SubtypeRule(
  library: String,
  evidence: String,
  root: String,
  flags: Set[String],
  concreteFlags: Set[String] = Set.empty,
  conditional: Boolean = false,
  reachedBy: Option[String] = None
) extends Rule:
  def entries(index: ClassIndex): List[Entry] =
      index.subtypesOf(root).filterNot(c => NativeImageMetadata.notRunInImage(c.name)).map { c =>
        val concrete = !c.isInterface && !c.isAbstract
        Entry(
          c.name,
          reachedBy.orElse(Option.when(conditional)(c.name)),
          flags ++ (if concrete then concreteFlags else Set.empty)
        )
      }

/** The providers listed in `META-INF/services/<service>`. */
final case class ServiceRule(library: String, evidence: String, service: String) extends Rule:
  def entries(index: ClassIndex): List[Entry] =
      index.services.getOrElse(service, Nil).filter(index.classes.contains).map(p =>
          Entry(p, flags = Set("allDeclaredConstructors"))
      )

/** The lazy val fields and the loaded classes that bytecode names with constants, for the classes
  * that exist. A class that has its lazy val offsets read at run time needs each lazy val field
  * registered, or `Unsafe.objectFieldOffset` fails when the class is initialized.
  */
case object ConstantMemberRule extends Rule:
  val library = "scala-library, cats, circe, scopt and every other Scala 3 jar"
  val evidence =
      "scala.runtime.LazyVals.getOffsetStatic(classOf[T].getDeclaredField(\"x$lzy1\")) reads the " +
          "offset of each lazy val and needs the field, and Class.forName with a constant name " +
          "loads a class"

  def entries(index: ClassIndex): List[Entry] =
      index.sites.filterNot(s =>
          NativeImageMetadata.initializedAtBuildTime(s.owner) ||
              NativeImageMetadata.notRunInImage(s.owner) ||
              NativeImageMetadata.notRunInImage(s.caller)
      ).flatMap { s =>
          s.kind match
            case "field" =>
                index.classes.get(s.owner).filter(_.fields(s.member)).map(c =>
                    Entry(c.name, Some(s.caller), fields = Set(s.member))
                )
            case _ =>
                Option.when(index.classes.contains(s.owner))(Entry(s.owner, Some(s.caller)))
      }
end ConstantMemberRule

object NativeImageMetadata:

  private val MetadataDir: Path = Paths.get("src/main/resources/META-INF/native-image")
  val GeneratedFile: Path =
      MetadataDir.resolve("io.appthreat/chennai-generated/reachability-metadata.json")
  val TracedFile: Path = MetadataDir.resolve("reachability-metadata.json")

  /** The packages that `graalVMNativeImageOptions` in build.sbt initializes at build time. A class
    * initialized there reads its lazy val offsets in the image builder, where reflection needs no
    * registration.
    */
  val BuildTimeInitialized: List[String] = List("io.appthreat.")

  /** The Scala compiler and REPL. The image is linked against them, but a native engine runs
    * `eval`, `complete` and expression flows on a JVM (JvmEngine.scala), so nothing in them is
    * reflected on inside the image. `rs$line$N` are the classes the REPL compiles as it runs.
    */
  private val NotRunInImage: List[String] = List("dotty.", "scala.tools.asm.", "rs$line$")

  def initializedAtBuildTime(className: String): Boolean =
      BuildTimeInitialized.exists(className.startsWith)

  def notRunInImage(className: String): Boolean = NotRunInImage.exists(className.startsWith)

  /** The command that rewrites the generated file and prunes the traced one. */
  val RegenerateCommand =
      "sbt \"Test/runMain io.appthreat.chennai.engine.nativeimage.GenerateNativeMetadata\""

  val rules: List[Rule] = List(
    SubtypeRule(
      "scala-library",
      "Enumeration.populateNameMap names a Value that was created without a name from the " +
          "fields (Class.getDeclaredFields) and methods (Class.getMethods) of the enumeration",
      "scala.Enumeration",
      flags = Set("allDeclaredFields", "allPublicMethods"),
      conditional = true
    ),
    SubtypeRule(
      "h2-mvstore (overflowdb on-disk storage)",
      "FilePath.<clinit> loads the file systems from a list of class names with Class.forName " +
          "and getDeclaredConstructor().newInstance()",
      "org.h2.store.fs.FilePath",
      flags = Set.empty,
      concreteFlags = Set("allDeclaredConstructors"),
      reachedBy = Some("org.h2.store.fs.FilePath")
    ),
    SubtypeRule(
      "h2-mvstore (overflowdb on-disk storage)",
      "MetaType.read restores a data type from its class name with Class.forName, then reads " +
          "its INSTANCE field or calls its constructor",
      "org.h2.mvstore.type.DataType",
      flags = Set("allDeclaredFields"),
      concreteFlags = Set("allDeclaredConstructors"),
      reachedBy = Some("org.h2.mvstore.type.MetaType")
    ),
    ServiceRule(
      "slf4j-api",
      "LoggerFactory.getServiceLoader loads the SLF4JServiceProvider that is on the classpath",
      "org.slf4j.spi.SLF4JServiceProvider"
    ),
    ConstantMemberRule
  )

  /** The entries the rules select for the classpath, merged per type and condition and sorted. */
  def generatedEntries(index: ClassIndex): List[Entry] =
      rules.flatMap(_.entries(index)).groupBy(e => (e.typeName, e.condition))
          .values.map(_.reduce(_.merge(_))).toList.sortBy(e =>
              (e.typeName, e.condition.getOrElse(""))
          )

  /** The data files of the chen jars, which their passes read by name (`Source.fromResource`) and
    * silently do without: the component tag vocabulary that `enrich` uses among them. The test data
    * that x2cpg also ships is left out.
    */
  def generatedResources(index: ClassIndex): List[String] =
      index.resources.keys.toList.filterNot(r =>
          r.startsWith("testcode/") || r.startsWith("symlink-to-") || r.endsWith(".xml")
      ).sorted

  private val printer = Printer.spaces2

  def renderGenerated(index: ClassIndex): String =
    val doc = Json.obj(
      "reflection" -> Json.fromValues(generatedEntries(index).map(_.toJson)),
      "resources" -> Json.fromValues(generatedResources(index).map(r =>
          Json.obj("glob" -> Json.fromString(r))
      ))
    )
    printer.print(doc) + "\n"

  /** The traced file without the entries that the generated ones cover, so a trace that records
    * them again cannot make the two files disagree, and without entries for classes that are not on
    * the classpath or that the image never runs.
    */
  def renderPruned(traced: String, generated: List[Entry], index: ClassIndex): String =
    val byType = generated.groupBy(_.typeName)
    val doc    = parse(traced).fold(e => throw IllegalStateException(e.toString), identity)
    val kept = doc.hcursor.downField("reflection").as[List[Json]].getOrElse(Nil).filterNot { e =>
      val name = e.hcursor.get[String]("type").toOption
      name.exists(n => notRunInImage(n) || !exists(n, index)) ||
      Entry.fromJson(e).exists(t => covers(byType.getOrElse(t.typeName, Nil), t))
    }
    val out = doc.asObject.get.add("reflection", Json.fromValues(kept))
    printer.print(Json.fromJsonObject(out)) + "\n"

  /** Whether the generated entries of one type already grant everything the traced one does. Only
    * generated entries that apply whenever the traced one applies count: an unconditional entry, or
    * one with the same condition. A traced entry without a condition is not covered by a generated
    * entry that waits for its own type to be reached, since a lookup by name happens before that.
    */
  def covers(generated: List[Entry], traced: Entry): Boolean =
    val applicable = generated.filter(g => g.condition.isEmpty || g.condition == traced.condition)
    val flags      = applicable.flatMap(_.flags).toSet
    val fields     = applicable.flatMap(_.fields).toSet
    val methods    = applicable.flatMap(_.methods).toSet
    def methodOk(m: (String, List[String])) =
        methods(m) || flags("allDeclaredMethods") || flags("allPublicMethods") ||
            (m._1 == "<init>" &&
                (flags("allDeclaredConstructors") || flags("allPublicConstructors")))
    applicable.nonEmpty && traced.flags.forall(flags) &&
    traced.fields.forall(f => fields(f) || flags("allDeclaredFields")) &&
    traced.methods.forall(methodOk)

  private val Primitives =
      Set("boolean", "byte", "char", "short", "int", "long", "float", "double")

  /** Whether a type named by the metadata is on the runtime classpath or in the JDK. */
  def exists(typeName: String, index: ClassIndex): Boolean =
    val element = typeName.takeWhile(_ != '[')
    Primitives(element) || index.classes.contains(element) ||
    Try(Class.forName(element, false, ClassLoader.getPlatformClassLoader)).isSuccess

  /** The runtime classpath that `runtimeClasspathFile` wrote, which excludes the test jars. */
  def classpathFromProperty(): List[Path] =
    val file = sys.props.getOrElse(
      "chennai.runtime.classpath.file",
      throw IllegalStateException(
        "chennai.runtime.classpath.file is not set; run through sbt, which sets it for Test"
      )
    )
    Files.readAllLines(Paths.get(file)).asScala.map(_.trim).filter(_.nonEmpty).map(Paths.get(_))
        .toList
end NativeImageMetadata

/** Rewrites the generated metadata for the runtime classpath and prunes the traced file. Run it
  * after `ci/trace-native-image.sh`, and after any dependency change:
  * {{{
  * sbt "Test/runMain io.appthreat.chennai.engine.nativeimage.GenerateNativeMetadata"
  * }}}
  */
object GenerateNativeMetadata:
  def main(args: Array[String]): Unit =
    val index     = ClassIndex.build(NativeImageMetadata.classpathFromProperty())
    val generated = NativeImageMetadata.generatedEntries(index)
    Files.createDirectories(NativeImageMetadata.GeneratedFile.getParent)
    Files.writeString(NativeImageMetadata.GeneratedFile, NativeImageMetadata.renderGenerated(index))
    Files.writeString(
      NativeImageMetadata.TracedFile,
      NativeImageMetadata.renderPruned(
        Files.readString(NativeImageMetadata.TracedFile),
        generated,
        index
      )
    )
    println(s"wrote ${generated.size} reflection entries to ${NativeImageMetadata.GeneratedFile}")
