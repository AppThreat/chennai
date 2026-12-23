package io.appthreat.chennai.engine

import io.shiftleft.semanticcpg.testing.MockCpg
import org.scalatest.matchers.should.Matchers
import org.scalatest.wordspec.AnyWordSpec

class EngineContextsTests extends AnyWordSpec with Matchers:

  private def semanticsFor(language: String) =
      EngineContexts.forGraph(MockCpg().withMetaData(language, List("base")).cpg).semantics

  "EngineContexts.forGraph" should:
    "add the C library flows to a C graph" in:
      semanticsFor("NEWC").forMethod("memcpy") shouldBe defined

    "keep the C library flows away from other languages" in:
      semanticsFor("PYTHONSRC").forMethod("memcpy") shouldBe empty

    "keep the operator flows on every graph" in:
      semanticsFor("NEWC").forMethod("<operator>.addition") shouldBe defined
      semanticsFor("PYTHONSRC").forMethod("<operator>.addition") shouldBe defined
