// Gives an input to parsePackageList, and prints the files that it finds.
import pkgdb.parsePackageList

fun fuzz(data: ByteArray, path: String) {
    parsePackageList(String(data)).forEach { println("record $it") }
    println("ok")
}
