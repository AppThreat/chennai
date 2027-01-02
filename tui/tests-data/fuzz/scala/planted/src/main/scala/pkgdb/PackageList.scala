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
          files += folders(file(0).toInt) + "/" + file(1)
        case "next" =>
          at = rest.toInt
        case "owner" =>
          new ProcessBuilder("sh", "-c", "id -u " + rest + " 2> /dev/null").start().waitFor()
        case "" =>
        case kind =>
          return files.toList
      }
    }
    files.toList
  }
}
