package io.appthreat.chennai.engine

import io.appthreat.dataflowengineoss.DefaultSemantics
import io.appthreat.dataflowengineoss.queryengine.EngineContext
import io.appthreat.dataflowengineoss.semanticsloader.Semantics
import io.shiftleft.codepropertygraph.Cpg
import io.shiftleft.semanticcpg.language.*

import scala.util.Try

/** The data-flow context to query an atom with, matching the semantics atom built its edges with.
  *
  * chen's `DefaultSemantics()` covers only what holds in every language. The C library summaries
  * (`strcpy`, `memcpy`, ...), the request readers of the JVM languages and the PHP and JavaScript
  * flows are added for the graph's own language.
  */
object EngineContexts:

  def forGraph(cpg: Cpg): EngineContext =
    val extra = Try(cpg.metaData.language.headOption).toOption.flatten
        .map(DefaultSemantics.flowsForLanguage)
        .getOrElse(Nil)
    if extra.isEmpty then EngineContext()
    else EngineContext(Semantics.fromList(DefaultSemantics().elements ++ extra))
