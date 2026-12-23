package io.appthreat.chennai.engine

import io.appthreat.chennai.engine.nativeimage.{ClassIndex, Entry, NativeImageMetadata}
import io.circe.Json
import io.circe.parser.parse
import org.scalatest.matchers.should.Matchers
import org.scalatest.wordspec.AnyWordSpec

import java.nio.file.{Files, Path, Paths}
import scala.jdk.CollectionConverters.*
import scala.util.Using

/** A native image reflects only on what its reachability metadata names, and reads only the
  * resources it lists. What is missing fails in the native binary alone, often silently, so the
  * committed metadata is held to the runtime classpath here.
  */
class NativeImageMetadataTests extends AnyWordSpec with Matchers:

  private lazy val index = ClassIndex.build(NativeImageMetadata.classpathFromProperty())

  private def metadataFiles: List[Path] =
      Using.resource(Files.walk(Paths.get("src/main/resources/META-INF/native-image")))(
        _.iterator.asScala.filter(_.toString.endsWith(".json")).toList
      )

  private def json(file: Path): Json =
      parse(Files.readString(file)).fold(e => fail(s"$file is not valid JSON: $e"), identity)

  /** Every type a reflection or JNI entry names, in either metadata format, with its condition. */
  private def namedTypes(document: Json): List[String] =
    val entries = document.asArray.getOrElse(
      List("reflection", "jni").flatMap(k =>
          document.hcursor.downField(k).as[List[Json]].getOrElse(Nil)
      )
    )
    entries.toList.flatMap { e =>
      val c = e.hcursor
      List(
        c.get[String]("type").toOption,
        c.get[String]("name").toOption,
        c.downField("condition").get[String]("typeReached").toOption
      ).flatten ++ c.downField("type").get[List[String]]("proxy").getOrElse(Nil)
    }

  "The native image metadata" should:
    "hold the generated file the rules select from the runtime classpath" in:
      withClue(s"Regenerate with: ${NativeImageMetadata.RegenerateCommand}\n"):
        Files.readString(NativeImageMetadata.GeneratedFile) shouldBe
            NativeImageMetadata.renderGenerated(index)

    "hold nothing traced that the generated file covers or that the image cannot use" in:
      val traced = Files.readString(NativeImageMetadata.TracedFile)
      withClue(s"Prune with: ${NativeImageMetadata.RegenerateCommand}\n"):
        traced shouldBe NativeImageMetadata.renderPruned(
          traced,
          NativeImageMetadata.generatedEntries(index),
          index
        )

    "name only classes that are on the classpath or in the JDK" in:
      val missing =
          for
            file <- metadataFiles
            name <- namedTypes(json(file))
            if !NativeImageMetadata.exists(name, index)
          yield s"$name in $file"
      missing shouldBe empty

    "name no compiler or REPL class" in:
      metadataFiles.flatMap(f => namedTypes(json(f)))
          .filter(NativeImageMetadata.notRunInImage) shouldBe empty

    "have rules that each still select a class" in:
      NativeImageMetadata.rules.filter(_.entries(index).isEmpty)
          .map(r => s"${r.library}: ${r.evidence}") shouldBe empty

    "list the component tag vocabulary that enrich reads" in:
      NativeImageMetadata.generatedResources(index) should contain("component-tags.json")

    "treat the packages build.sbt initializes at build time as such" in:
      val build = Files.readString(Paths.get("build.sbt"))
      NativeImageMetadata.BuildTimeInitialized.foreach(p =>
          build should include(s"--initialize-at-build-time=$p*")
      )

  "Pruning" should:
    "keep a traced entry unless a generated one applies under the same condition" in:
      val traced = Entry("a.B", fields = Set("x"))
      NativeImageMetadata.covers(
        List(Entry("a.B", Some("a.B"), Set("allDeclaredFields"))),
        traced
      ) shouldBe false
      NativeImageMetadata.covers(
        List(Entry("a.B", None, Set("allDeclaredFields"))),
        traced
      ) shouldBe
          true

    "tell a class that is gone from a JDK or array type" in:
      NativeImageMetadata.exists("org.h2.store.fs.FilePathDisk", index) shouldBe false
      NativeImageMetadata.exists("org.h2.store.fs.FilePath[]", index) shouldBe true
      NativeImageMetadata.exists("java.lang.String[][]", index) shouldBe true
      NativeImageMetadata.exists("byte[]", index) shouldBe true
end NativeImageMetadataTests
