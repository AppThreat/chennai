// Gives an input to PackageList.parse, and prints the files that it finds.
import java.nio.charset.StandardCharsets;
import pkgdb.PackageList;

public class Harness {
    public static void fuzz(byte[] data, String path) throws Throwable {
        for (String file : PackageList.parse(new String(data, StandardCharsets.UTF_8))) {
            System.out.println("record " + file);
        }
        System.out.println("ok");
    }
}
