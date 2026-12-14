import jadx.api.*;
import java.io.File;
import java.nio.file.*;
import java.util.*;

class KestrelDex {
    public static void main(String[] args) throws Exception {
        JadxArgs options = new JadxArgs();
        options.setInputFiles(Arrays.stream(args).map(File::new).toList());
        options.setSkipResources(true);
        options.setThreadsCount(2);
        long total = 0;
        int id = 0;
        try (JadxDecompiler jadx = new JadxDecompiler(options)) {
            jadx.load();
            for (JavaClass cls : jadx.getClasses()) {
                String source = "", smali = "";
                try { source = cls.getCode(); } catch (RuntimeException ignored) {}
                try { smali = cls.getSmali(); } catch (RuntimeException ignored) {}
                total += source.length() + smali.length();
                Files.writeString(Path.of(id + ".java"), source);
                Files.writeString(Path.of(id + ".smali"), smali);
                Files.writeString(Path.of(id + ".name"), cls.getFullName());
                id++;
            }
            Files.writeString(Path.of("errors"), Integer.toString(jadx.getErrorsCount()));
        }
    }
}
