package pkgdb

import java.io.IOException

/** Returns the files that are listed in [text], the list of files of a package. */
fun parsePackageList(text: String): List<String> {
    val lines = text.split("\n")
    if (!lines[0].matches(Regex("folders [0-9]{1,9}"))) throw IOException("not a package list")
    val size = lines[0].substring(8).toInt()
    if (size > lines.size - 1) throw IOException("the list of folders ends early")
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
                if (!index.matches(Regex("[0-9]{1,9}")) || index.toInt() >= size) throw IOException("there is no folder $index")
                files += folders[index.toInt()] + "/" + rest.substringAfter(" ", "")
            }
            "next" -> {
                // Only forward, so that it ends.
                if (!rest.matches(Regex("[0-9]{1,9}")) || rest.toInt() < at) throw IOException("$rest is no line after this one")
                at = rest.toInt()
            }
            "owner" -> if (!rest.matches(Regex("[a-z]+"))) throw IOException("$rest is no name")
            "" -> {}
            else -> throw IOException("the kind $kind is unknown")
        }
    }
    return files
}
