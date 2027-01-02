// Writes valid files and files with one suspected defect each.
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;

public class Main {
    static final List<String> VALID = List.of("folders 2", "/bin", "/etc", "file 0 ls", "next 5", "file 1 hosts.conf");
    static final List<String> RECORDS = List.of("/bin/ls", "/etc/hosts.conf");

    static void write(String path, List<String> lines, List<String> records) throws Exception {
        Files.write(Path.of(path), lines);
        if (!records.isEmpty()) {
            Files.write(Path.of(path + ".records"), records);
        }
    }

    static List<String> changed(int at, String line) {
        List<String> lines = new ArrayList<>(VALID);
        lines.set(at, line);
        return lines;
    }

    public static void main(String[] args) throws Exception {
        String seeds = args[0] + "/";
        String cases = args[1] + "/";
        write(seeds + "two-folders.txt", VALID, RECORDS);
        write(seeds + "empty.txt", List.of("folders 0"), List.of());
        write(cases + "control.txt", VALID, RECORDS);
        write(cases + "folder-missing.txt", changed(3, "file 7 ls"), List.of());
        write(cases + "next-loop.txt", changed(4, "next 4"), List.of());
        write(cases + "folders-many.txt", List.of("folders 999999999"), List.of());
        write(cases + "kind-unknown.txt", changed(4, "link 0 ls"), RECORDS);
        write(cases + "owner-command.txt", changed(4, "owner $(chennai-mark)"), List.of());
    }
}
