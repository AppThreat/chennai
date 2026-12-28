package io.appthreat.chennai.engine

import io.shiftleft.semanticcpg.language.*
import io.shiftleft.semanticcpg.testing.MockCpg
import org.scalatest.matchers.should.Matchers
import org.scalatest.wordspec.AnyWordSpec

import java.nio.file.Files

class SourceNamesTests extends AnyWordSpec with Matchers:

  private val sources = Map(
    "app/src/main/scala/shop/Orders.scala" -> Set("Orders"),
    "app/src/main/scala/shop/Model.scala"  -> Set("Item", "Price"),
    "app/src/main/scala/other/Main.scala"  -> Set("Main"),
    "tool/src/main/scala/tool/Main.scala"  -> Set("Main")
  )

  "SourceNames" should:
    "find the source of a class by its package, or by what the file defines" in:
      def of(name: String) = SourceNames.source(name, sources)
      of("shop/Orders") shouldBe Some("app/src/main/scala/shop/Orders.scala")
      of("shop/Orders$Line$") shouldBe Some("app/src/main/scala/shop/Orders.scala")
      of("shop/Price$") shouldBe Some("app/src/main/scala/shop/Model.scala")
      of("shop/Model$package$") shouldBe Some("app/src/main/scala/shop/Model.scala")
      of("tool/Main") shouldBe Some("tool/src/main/scala/tool/Main.scala")
      // Two files could be meant, or none.
      of("elsewhere/Main") shouldBe None
      of("lib/Client") shouldBe None

    "replace the names in an atom and leave those of dependencies" in:
      val root   = Files.createTempDirectory("sources")
      val folder = Files.createDirectories(root.resolve("src/main/scala/shop"))
      Files.writeString(folder.resolve("Orders.scala"), "package shop\nfinal case class Orders()\n")
      val unpacked = "/tmp/jimple2cpg-123/"
      val cpg = MockCpg()
          .withMetaData("JAVA", List("base"))
          .withFile(s"${unpacked}shop/Orders$$.class")
          .withFile("a.c")
          .withMethod("own", external = false, fileName = s"${unpacked}shop/Orders$$.class")
          .withMethod("lib", external = false, fileName = s"${unpacked}lib/Client.class")
          .cpg
      SourceNames.restore(cpg, root.toString)
      val source = "src/main/scala/shop/Orders.scala"
      cpg.file.name.toSet should contain allOf (source, "a.c")
      cpg.method.name("own").filename.l shouldBe List(source)
      cpg.method.name("lib").filename.l shouldBe List(s"${unpacked}lib/Client.class")

    "name the classes of a package as the package does" in:
      val unpacked = "/tmp/jimple2cpg-123/"
      val cpg = MockCpg()
          .withMetaData("JAVA", List("base"))
          .withFile(s"${unpacked}shop/Orders$$Line.class")
          .withMethod("own", external = false, fileName = s"${unpacked}shop/Orders$$Line.class")
          .cpg
      val diff = overflowdb.BatchedUpdate.DiffGraphBuilder()
      diff.setNodeProperty(cpg.metaData.head, "ROOT", "/work/app.jar")
      overflowdb.BatchedUpdate.applyDiff(cpg.graph, diff)
      SourceNames.restore(cpg, Files.createTempDirectory("beside").toString)
      cpg.file.name.toSet should contain("shop/Orders$Line.class")
      cpg.method.name("own").filename.l shouldBe List("shop/Orders$Line.class")
end SourceNamesTests
