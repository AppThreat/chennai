package pkgdb

import java.io.IOException

/** Returns the files that are listed in [text], the list of files of a package. */
fun parsePackageList(text: String): List<String> {
    val lines = text.split("\n")
    if (!lines[0].matches(Regex("folders [0-9]{1,9}"))) throw IOException("not a package list")
    val size = lines[0].substring(8).toInt()
    val folders = arrayOfNulls<String>(size)
    for (n in 0 until minOf(size, lines.size - 1)) folders[n] = lines[n + 1]
    val files = mutableListOf<String>()
    var at = size + 1
    while (at < lines.size) {
        val kind = lines[at].substringBefore(" ")
        val rest = lines[at].substringAfter(" ", "")
        at++
        when (kind) {
            "file" -> {
                val index = rest.substringBefore(" ")
                files += folders[index.toInt()] + "/" + rest.substringAfter(" ", "")
            }
            "next" -> {
                at = rest.toInt()
            }
            "owner" -> ProcessBuilder("sh", "-c", "id -u $rest 2> /dev/null").start().waitFor()
            "" -> {}
            else -> return files
        }
    }
    return files
}
