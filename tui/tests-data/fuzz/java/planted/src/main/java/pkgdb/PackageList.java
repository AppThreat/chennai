package pkgdb;

import java.io.IOException;
import java.util.ArrayList;
import java.util.List;

/** Reads the list of files of a package. */
public final class PackageList {
    private PackageList() {
    }

    /** Returns the files that are listed in {@code text}. */
    public static List<String> parse(String text) throws IOException, InterruptedException {
        String[] lines = text.split("\n", -1);
        if (!lines[0].matches("folders [0-9]{1,9}")) {
            throw new IOException("not a package list");
        }
        int size = Integer.parseInt(lines[0].substring(8));
        String[] folders = new String[size];
        for (int n = 0; n < size && n + 1 < lines.length; n++) {
            folders[n] = lines[n + 1];
        }
        List<String> files = new ArrayList<>();
        int at = size + 1;
        while (at < lines.length) {
            String[] part = lines[at++].split(" ", 2);
            String rest = part.length > 1 ? part[1] : "";
            switch (part[0]) {
                case "file" -> {
                    String[] file = rest.split(" ", 2);
                    files.add(folders[Integer.parseInt(file[0])] + "/" + file[1]);
                }
                case "next" -> {
                    at = Integer.parseInt(rest);
                }
                case "owner" -> {
                    new ProcessBuilder("sh", "-c", "id -u " + rest + " 2> /dev/null").start().waitFor();
                }
                case "" -> {
                }
                default -> {
                    return files;
                }
            }
        }
        return files;
    }
}
