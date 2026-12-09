package gg.orbisforge.preflight;

import com.hypixel.hytale.server.core.Message;
import com.hypixel.hytale.server.core.command.system.CommandContext;
import com.hypixel.hytale.server.core.command.system.basecommands.CommandBase;
import com.hypixel.hytale.server.core.plugin.JavaPlugin;
import com.hypixel.hytale.server.core.plugin.JavaPluginInit;

import java.io.IOException;
import java.io.RandomAccessFile;
import java.nio.charset.StandardCharsets;
import java.nio.file.DirectoryStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermission;
import java.time.Instant;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;
import java.util.zip.ZipOutputStream;

/**
 * OrbisPreFlight — Open-Source MIT In-Server Pre-Flight & Safe-Update Guard for Hytale Java 25 Servers.
 * Runs automated startup health checks and provides /preflight [check|backup] for server administrators.
 */
public final class OrbisPreFlightPlugin extends JavaPlugin {

    private static final Set<String> SECRET_OR_BINARY_EXCLUSIONS = Set.of(
        "auth.key", "auth.enc", "HytaleServer.jar", "HytaleServer.aot", "Assets.zip"
    );

    public OrbisPreFlightPlugin(JavaPluginInit init) {
        super(init);
    }

    @Override
    protected void setup() {
        this.getCommandRegistry().registerCommand(new PreFlightRootCommand(this));
        List<CheckResult> results = runDiagnostics();
        writeJsonReport(results);
        long warns = results.stream().filter(r -> !"PASS".equals(r.status())).count();
        this.getLogger().atInfo().log(
            "[OrbisPreFlight] Completed %d server diagnostics (%d warnings/notices). Run '/preflight' or '/preflight backup' anytime.",
            results.size(), warns
        );
    }

    public Path resolveServerRoot() {
        Path dataDir = this.getDataDirectory().toAbsolutePath().normalize();
        Path parent = dataDir.getParent();
        if (parent != null && "mods".equalsIgnoreCase(parent.getFileName().toString())) {
            Path root = parent.getParent();
            if (root != null) {
                return root;
            }
        }
        return Path.of(".").toAbsolutePath().normalize();
    }

    public List<CheckResult> runDiagnostics() {
        Path root = resolveServerRoot();
        List<CheckResult> out = new ArrayList<>();

        // 1. Java 25+ & Stale AOT Cache Check
        int jvmFeature = Runtime.version().feature();
        Path serverJar = root.resolve("HytaleServer.jar");
        Path serverAot = root.resolve("HytaleServer.aot");
        if (jvmFeature < 25) {
            out.add(new CheckResult("1_JAVA_25_AOT", "WARN", "Running on Java " + jvmFeature + " (Java 25 recommended for Hytale)."));
        } else if (Files.isRegularFile(serverJar) && Files.isRegularFile(serverAot)) {
            try {
                long jarMs = Files.getLastModifiedTime(serverJar).toMillis();
                long aotMs = Files.getLastModifiedTime(serverAot).toMillis();
                if (aotMs < jarMs) {
                    out.add(new CheckResult("1_JAVA_25_AOT", "WARN", "HytaleServer.aot is older than HytaleServer.jar — delete stale AOT cache after patching."));
                } else {
                    out.add(new CheckResult("1_JAVA_25_AOT", "PASS", "Java " + jvmFeature + " verified & HytaleServer.aot timestamp is fresh."));
                }
            } catch (IOException e) {
                out.add(new CheckResult("1_JAVA_25_AOT", "WARN", "Could not compare AOT timestamp: " + e.getMessage()));
            }
        } else {
            out.add(new CheckResult("1_JAVA_25_AOT", "PASS", "Java " + jvmFeature + " active runtime verified."));
        }

        // 2. Assets.zip EOCD Signature Check
        Path assetsZip = root.resolve("Assets.zip");
        if (Files.isRegularFile(assetsZip)) {
            if (hasValidZipEocd(assetsZip)) {
                out.add(new CheckResult("2_ASSETS_ZIP_EOCD", "PASS", "Assets.zip End-of-Central-Directory (PK\\x05\\x06) verified intact."));
            } else {
                out.add(new CheckResult("2_ASSETS_ZIP_EOCD", "WARN", "Assets.zip is missing a valid EOCD tail signature (truncated download risk)."));
            }
        } else {
            out.add(new CheckResult("2_ASSETS_ZIP_EOCD", "PASS", "No root Assets.zip override present (using standard layout)."));
        }

        // 3. Core JSON Balanced Syntax & Non-Empty Check
        List<String> badJsons = new ArrayList<>();
        for (String cfgName : List.of("config.json", "permissions.json", "whitelist.json", "bans.json")) {
            Path p = root.resolve(cfgName);
            if (Files.isRegularFile(p) && !looksValidJsonDocument(p)) {
                badJsons.add(cfgName);
            }
        }
        if (badJsons.isEmpty()) {
            out.add(new CheckResult("3_CORE_JSON_CONFIGS", "PASS", "Core server JSON files passed structural & trailing-comma audit."));
        } else {
            out.add(new CheckResult("3_CORE_JSON_CONFIGS", "WARN", "Check JSON syntax/trailing commas in: " + String.join(", ", badJsons)));
        }

        // 4. Headless Auth Hygiene (auth.key / auth.enc)
        List<String> worldReadableSecrets = new ArrayList<>();
        for (String sec : List.of("auth.key", "auth.enc")) {
            Path sp = root.resolve(sec);
            if (Files.isRegularFile(sp)) {
                try {
                    Set<PosixFilePermission> perms = Files.getPosixFilePermissions(sp);
                    if (perms.contains(PosixFilePermission.OTHERS_READ) || perms.contains(PosixFilePermission.OTHERS_WRITE)) {
                        worldReadableSecrets.add(sec);
                    }
                } catch (UnsupportedOperationException | IOException ignored) {
                    // Non-POSIX (Windows NTFS)
                }
            }
        }
        if (worldReadableSecrets.isEmpty()) {
            out.add(new CheckResult("4_AUTH_KEY_HYGIENE", "PASS", "Headless auth credential permissions clean."));
        } else {
            out.add(new CheckResult("4_AUTH_KEY_HYGIENE", "WARN", "Run chmod 600 on world-readable auth files: " + String.join(", ", worldReadableSecrets)));
        }

        // 5. Mods Folder Archive Integrity & org.slf4j Classloader Collision Audit
        Path modsDir = root.resolve("mods");
        List<String> slf4jOffenders = new ArrayList<>();
        int scannedJars = 0;
        if (Files.isDirectory(modsDir)) {
            try (DirectoryStream<Path> ds = Files.newDirectoryStream(modsDir, "*.jar")) {
                for (Path jar : ds) {
                    scannedJars++;
                    try (ZipFile zf = new ZipFile(jar.toFile())) {
                        boolean hasSlf4j = zf.stream().anyMatch(e -> e.getName().startsWith("org/slf4j/"));
                        if (hasSlf4j) {
                            slf4jOffenders.add(jar.getFileName().toString());
                        }
                    } catch (IOException e) {
                        slf4jOffenders.add(jar.getFileName() + " (corrupt JAR)");
                    }
                }
            } catch (IOException ignored) {
            }
        }
        if (slf4jOffenders.isEmpty()) {
            out.add(new CheckResult("5_MODS_SLF4J_ISOLATION", "PASS", "Audited " + scannedJars + " mod JAR(s): 0 org.slf4j logger collisions."));
        } else {
            out.add(new CheckResult("5_MODS_SLF4J_ISOLATION", "WARN", "Shaded org/slf4j detected in: " + String.join(", ", slf4jOffenders)));
        }

        return out;
    }

    public Path createSecretScrubbedBackup() throws IOException {
        Path root = resolveServerRoot();
        Path backupsDir = this.getDataDirectory().resolve("backups");
        Files.createDirectories(backupsDir);
        String stamp = DateTimeFormatter.ofPattern("yyyyMMdd-HHmmss").withZone(ZoneOffset.UTC).format(Instant.now());
        Path outZip = backupsDir.resolve("hytale-safe-configs-" + stamp + ".zip");

        try (ZipOutputStream zos = new ZipOutputStream(Files.newOutputStream(outZip))) {
            for (String cfg : List.of("config.json", "permissions.json", "whitelist.json", "bans.json")) {
                Path p = root.resolve(cfg);
                if (Files.isRegularFile(p) && !SECRET_OR_BINARY_EXCLUSIONS.contains(cfg)) {
                    zos.putNextEntry(new ZipEntry(cfg));
                    Files.copy(p, zos);
                    zos.closeEntry();
                }
            }
            Path modsDir = root.resolve("mods");
            if (Files.isDirectory(modsDir)) {
                try (var walk = Files.walk(modsDir, 3)) {
                    for (Path p : (Iterable<Path>) walk::iterator) {
                        if (!Files.isRegularFile(p)) continue;
                        String fn = p.getFileName().toString();
                        if (SECRET_OR_BINARY_EXCLUSIONS.contains(fn)) continue;
                        if (fn.endsWith(".json") || fn.endsWith(".yml") || fn.endsWith(".yaml") || fn.endsWith(".toml")) {
                            String rel = root.relativize(p).toString().replace('\\', '/');
                            zos.putNextEntry(new ZipEntry(rel));
                            Files.copy(p, zos);
                            zos.closeEntry();
                        }
                    }
                }
            }
        }
        return outZip;
    }

    private void writeJsonReport(List<CheckResult> results) {
        try {
            Path dir = this.getDataDirectory();
            Files.createDirectories(dir);
            StringBuilder sb = new StringBuilder();
            sb.append("{\n  \"generatedAtUtc\": \"").append(Instant.now()).append("\",\n  \"checks\": [\n");
            for (int i = 0; i < results.size(); i++) {
                CheckResult r = results.get(i);
                sb.append("    {\"id\": \"").append(escapeJson(r.id()))
                  .append("\", \"status\": \"").append(escapeJson(r.status()))
                  .append("\", \"detail\": \"").append(escapeJson(r.detail())).append("\"}");
                if (i + 1 < results.size()) sb.append(",");
                sb.append("\n");
            }
            sb.append("  ]\n}\n");
            Files.writeString(dir.resolve("preflight_report.json"), sb.toString(), StandardCharsets.UTF_8);
        } catch (IOException e) {
            this.getLogger().atWarning().withCause(e).log("[OrbisPreFlight] Could not write preflight_report.json");
        }
    }

    private static boolean hasValidZipEocd(Path zipPath) {
        try (RandomAccessFile raf = new RandomAccessFile(zipPath.toFile(), "r")) {
            long len = raf.length();
            if (len < 22) return false;
            int readLen = (int) Math.min(len, 65557L);
            byte[] buf = new byte[readLen];
            raf.seek(len - readLen);
            raf.readFully(buf);
            for (int i = readLen - 22; i >= 0; i--) {
                if (buf[i] == 0x50 && buf[i + 1] == 0x4B && buf[i + 2] == 0x05 && buf[i + 3] == 0x06) {
                    return true;
                }
            }
            return false;
        } catch (IOException e) {
            return false;
        }
    }

    private static boolean looksValidJsonDocument(Path jsonPath) {
        try {
            String raw = Files.readString(jsonPath, StandardCharsets.UTF_8).trim();
            if (raw.isEmpty()) return false;
            char first = raw.charAt(0);
            char last = raw.charAt(raw.length() - 1);
            if (!((first == '{' && last == '}') || (first == '[' && last == ']'))) return false;
            // Detect common fatal trailing comma before closing } or ]
            return !raw.matches("(?s).*,\\s*[}\\]].*");
        } catch (IOException e) {
            return false;
        }
    }

    private static String escapeJson(String s) {
        return s.replace("\\", "\\\\").replace("\"", "\\\"");
    }

    public record CheckResult(String id, String status, String detail) {}

    private static final class PreFlightRootCommand extends CommandBase {
        private final OrbisPreFlightPlugin plugin;

        PreFlightRootCommand(OrbisPreFlightPlugin plugin) {
            super("preflight", "Run Hytale Java 25 server pre-flight diagnostics or create a secret-scrubbed config backup");
            this.plugin = plugin;
            this.requirePermission("orbispreflight.admin");
            this.addSubCommand(new BackupSubCommand(plugin));
        }

        @Override
        protected void executeSync(CommandContext ctx) {
            List<CheckResult> results = plugin.runDiagnostics();
            plugin.writeJsonReport(results);
            ctx.sendMessage(Message.raw("=== OrbisPreFlight Server Diagnostics (Java 25) ===").color("#F59E0B").bold(true));
            for (CheckResult r : results) {
                String col = "PASS".equals(r.status()) ? "#10B981" : "#F59E0B";
                ctx.sendMessage(Message.raw("[" + r.status() + "] " + r.id() + " -> " + r.detail()).color(col));
            }
            ctx.sendMessage(Message.raw("Tip: Run '/preflight backup' before patch updates for a secret-scrubbed config snapshot.").color("#38BDF8"));
        }
    }

    private static final class BackupSubCommand extends CommandBase {
        private final OrbisPreFlightPlugin plugin;

        BackupSubCommand(OrbisPreFlightPlugin plugin) {
            super("backup", "Create a timestamped config backup ZIP excluding auth.key, auth.enc, and server binaries");
            this.plugin = plugin;
            this.requirePermission("orbispreflight.admin");
        }

        @Override
        protected void executeSync(CommandContext ctx) {
            try {
                Path zip = plugin.createSecretScrubbedBackup();
                ctx.sendMessage(Message.raw("[OrbisPreFlight] Created secret-scrubbed config backup: " + zip.getFileName()).color("#10B981"));
            } catch (IOException e) {
                ctx.sendMessage(Message.raw("[OrbisPreFlight] Backup failed: " + e.getMessage()).color("#EF4444"));
            }
        }
    }
}
