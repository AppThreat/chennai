package pkgdb

import java.io.IOException
import scala.collection.mutable.ListBuffer

/** Reads the list of files of a package. */
object PackageList {
  /** Returns the files that are listed in `text`. */
  def parse(text: String): List[String] = {
    val lines = text.split("\n", -1)
    if (!lines(0).matches("folders [0-9]{1,9}")) throw new IOException("not a package list")
    val size = lines(0).substring(8).toInt
    if (size > lines.length - 1) throw new IOException("the list of folders ends early")
    val folders = new Array[String](size)
    for (n <- 0 until math.min(size, lines.length - 1)) folders(n) = lines(n + 1)
    val files = ListBuffer[String]()
    var at = size + 1
    while (at < lines.length) {
      val part = lines(at).split(" ", 2)
      val rest = if (part.length > 1) part(1) else ""
      at += 1
      part(0) match {
        case "file" =>
          val file = rest.split(" ", 2)
          if (!file(0).matches("[0-9]{1,9}") || file(0).toInt >= size || file.length < 2) throw new IOException("there is no folder " + file(0))
          files += folders(file(0).toInt) + "/" + file(1)
        case "next" =>
          // Only forward, so that it ends.
          if (!rest.matches("[0-9]{1,9}") || rest.toInt < at) throw new IOException(rest + " is no line after this one")
          at = rest.toInt
        case "owner" =>
          if (!rest.matches("[a-z]+")) throw new IOException(rest + " is no name")
        case "" =>
        case kind =>
          throw new IOException("the kind " + kind + " is unknown")
      }
    }
    files.toList
  }
}
