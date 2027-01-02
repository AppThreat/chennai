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
        if (size > lines.length - 1) {
            throw new IOException("the list of folders ends early");
        }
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
                    if (!file[0].matches("[0-9]{1,9}") || Integer.parseInt(file[0]) >= size || file.length < 2) {
                        throw new IOException("there is no folder " + file[0]);
                    }
                    files.add(folders[Integer.parseInt(file[0])] + "/" + file[1]);
                }
                case "next" -> {
                    // Only forward, so that it ends.
                    if (!rest.matches("[0-9]{1,9}") || Integer.parseInt(rest) < at) {
                        throw new IOException(rest + " is no line after this one");
                    }
                    at = Integer.parseInt(rest);
                }
                case "owner" -> {
                    if (!rest.matches("[a-z]+")) {
                        throw new IOException(rest + " is no name");
                    }
                }
                case "" -> {
                }
                default -> {
                    throw new IOException("the kind " + part[0] + " is unknown");
                }
            }
        }
        return files;
    }
}
