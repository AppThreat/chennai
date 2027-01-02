// Gives an input to PackageList.parse, and prints the files that it finds.
import pkgdb.PackageList

object Harness {
  def fuzz(data: Array[Byte], path: String): Unit = {
    PackageList.parse(new String(data, "UTF-8")).foreach(file => println("record " + file))
    println("ok")
  }
}
