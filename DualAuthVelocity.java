import com.google.inject.Inject;
import com.velocitypowered.api.command.CommandSource;
import com.velocitypowered.api.command.SimpleCommand;
import com.velocitypowered.api.event.EventTask;
import com.velocitypowered.api.event.Subscribe;
import com.velocitypowered.api.event.command.CommandExecuteEvent;
import com.velocitypowered.api.event.connection.DisconnectEvent;
import com.velocitypowered.api.event.connection.PostLoginEvent;
import com.velocitypowered.api.event.connection.PreLoginEvent;
import com.velocitypowered.api.event.player.PlayerChatEvent;
import com.velocitypowered.api.event.player.PlayerChooseInitialServerEvent;
import com.velocitypowered.api.event.player.ServerPreConnectEvent;
import com.velocitypowered.api.event.proxy.ProxyInitializeEvent;
import com.velocitypowered.api.plugin.annotation.DataDirectory;
import com.velocitypowered.api.proxy.Player;
import com.velocitypowered.api.proxy.ProxyServer;
import net.kyori.adventure.text.Component;
import net.kyori.adventure.text.format.NamedTextColor;
import org.slf4j.Logger;

import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;
import java.io.IOException;
import java.io.Reader;
import java.io.Writer;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.time.Duration;
import java.util.*;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.TimeUnit;

/**
 * Logowanie premium i non-premium na Velocity.
 * W velocity.toml zostaw online-mode = true: jesli plugin nie wystartuje, wejda tylko premium.
 */
public final class DualAuthVelocity {
    private record Account(String name, boolean premium, String hash) {}

    private final ProxyServer server;
    private final Logger logger;
    private final Path dir;
    private final HttpClient http = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(5)).build();

    private final Map<String, Account> accounts = new ConcurrentHashMap<>();
    private final Set<UUID> pending = ConcurrentHashMap.newKeySet();
    private final Set<UUID> busy = ConcurrentHashMap.newKeySet();
    private final Map<String, Integer> fails = new ConcurrentHashMap<>();
    private final Set<String> protectedNicks = new HashSet<>();
    private String lobby;
    private String afterLogin;

    @Inject
    public DualAuthVelocity(ProxyServer server, Logger logger, @DataDirectory Path dir) {
        this.server = server;
        this.logger = logger;
        this.dir = dir;
    }

    @Subscribe
    public void onInit(ProxyInitializeEvent e) {
        try {
            loadConfig();
            loadAccounts();
        } catch (IOException ex) {
            // bez komend i listenerow nizej zostaje online-mode z velocity.toml
            throw new IllegalStateException("Nie mozna wczytac plikow DualAuth", ex);
        }
        register("register", this::registerCommand);
        register("login", this::loginCommand);
        register("changepassword", this::changePasswordCommand);
        ready = true;
    }

    private volatile boolean ready;

    // ---------- pliki ----------

    private void loadConfig() throws IOException {
        Files.createDirectories(dir);
        Path file = dir.resolve("config.properties");
        if (!Files.exists(file)) {
            Files.writeString(file, """
                    # serwer, na ktorym gracze non-premium czekaja na logowanie (nazwa z velocity.toml)
                    lobby=lobby
                    # gdzie przeniesc po zalogowaniu (puste = zostaja w lobby)
                    after-login=
                    # nicki, ktore ZAWSZE wymagaja premium, po przecinku (administracja)
                    protected-nicks=
                    """);
        }
        Properties p = read(file);
        lobby = p.getProperty("lobby", "lobby").trim();
        afterLogin = p.getProperty("after-login", "").trim();
        for (String n : p.getProperty("protected-nicks", "").split(",")) {
            if (!n.isBlank()) protectedNicks.add(n.trim().toLowerCase(Locale.ROOT));
        }
        if (server.getServer(lobby).isEmpty()) {
            logger.error("Nie ma serwera '{}' w velocity.toml, popraw config.properties", lobby);
        }
    }

    private static Properties read(Path file) throws IOException {
        Properties p = new Properties();
        try (Reader r = Files.newBufferedReader(file, StandardCharsets.UTF_8)) {
            p.load(r);
        }
        return p;
    }

    private void loadAccounts() throws IOException {
        Path file = dir.resolve("accounts.properties");
        if (!Files.exists(file)) return;
        Properties p = read(file);
        for (String key : p.stringPropertyNames()) {
            String[] v = p.getProperty(key).split("\\|", -1);
            accounts.put(key, new Account(v[0], Boolean.parseBoolean(v[1]), v[2]));
        }
    }

    private synchronized void save(Account account) {
        accounts.put(account.name().toLowerCase(Locale.ROOT), account);
        Properties p = new Properties();
        accounts.forEach((k, a) -> p.setProperty(k, a.name() + "|" + a.premium() + "|" + a.hash()));
        try {
            Path tmp = dir.resolve("accounts.tmp");
            try (Writer w = Files.newBufferedWriter(tmp, StandardCharsets.UTF_8)) {
                p.store(w, "DualAuth");
            }
            Files.move(tmp, dir.resolve("accounts.properties"), StandardCopyOption.REPLACE_EXISTING);
        } catch (IOException e) {
            logger.error("Nie mozna zapisac kont", e);
        }
    }

    // ---------- wejscie ----------

    @Subscribe
    public EventTask onPreLogin(PreLoginEvent e) {
        return EventTask.async(() -> {
            if (!ready || !e.getResult().isAllowed()) return;
            String name = e.getUsername();
            String key = name.toLowerCase(Locale.ROOT);
            Account a = accounts.get(key);
            try {
                if (protectedNicks.contains(key) || (a != null && a.premium())) {
                    e.setResult(PreLoginEvent.PreLoginComponentResult.forceOnlineMode());
                } else if (a != null) {
                    e.setResult(a.name().equals(name)
                            ? PreLoginEvent.PreLoginComponentResult.forceOfflineMode()
                            : PreLoginEvent.PreLoginComponentResult.denied(red("Uzyj dokladnie nicku: " + a.name())));
                } else {
                    e.setResult(isMojangName(name)
                            ? PreLoginEvent.PreLoginComponentResult.forceOnlineMode()
                            : PreLoginEvent.PreLoginComponentResult.forceOfflineMode());
                }
            } catch (Exception ex) {
                logger.warn("Nie mozna sprawdzic nicku {}", name, ex);
                e.setResult(PreLoginEvent.PreLoginComponentResult.denied(red("Sprobuj ponownie za chwile.")));
            }
        });
    }

    private boolean isMojangName(String name) throws IOException, InterruptedException {
        if (!name.matches("[A-Za-z0-9_]{3,16}")) throw new IOException("Niedozwolony nick");
        HttpRequest request = HttpRequest.newBuilder(URI.create("https://api.mojang.com/users/profiles/minecraft/" + name))
                .timeout(Duration.ofSeconds(8)).build();
        int code = http.send(request, HttpResponse.BodyHandlers.discarding()).statusCode();
        if (code == 200) return true;
        if (code == 204 || code == 404) return false;
        throw new IOException("Mojang API: HTTP " + code);
    }

    @Subscribe
    public void onPostLogin(PostLoginEvent e) {
        Player p = e.getPlayer();
        if (p.isOnlineMode()) {
            String key = p.getUsername().toLowerCase(Locale.ROOT);
            Account a = accounts.get(key);
            if (a == null || !a.premium()) {
                save(new Account(p.getUsername(), true, a == null ? "" : a.hash()));
            }
            return;
        }
        pending.add(p.getUniqueId());
        server.getScheduler().buildTask(this, () -> {
            if (p.isActive() && pending.contains(p.getUniqueId())
                    && server.getPlayer(p.getUniqueId()).orElse(null) == p) {
                p.disconnect(red("Minal czas na logowanie."));
            }
        }).delay(60, TimeUnit.SECONDS).schedule();
    }

    @Subscribe
    public void onInitialServer(PlayerChooseInitialServerEvent e) {
        Player p = e.getPlayer();
        if (!pending.contains(p.getUniqueId())) return;
        server.getServer(lobby).ifPresent(e::setInitialServer);
        p.sendMessage(Component.text(accounts.containsKey(p.getUsername().toLowerCase(Locale.ROOT))
                ? "Zaloguj sie: /login <haslo>"
                : "Zarejestruj sie: /register <haslo> <haslo>", NamedTextColor.YELLOW));
    }

    @Subscribe
    public void onDisconnect(DisconnectEvent e) {
        pending.remove(e.getPlayer().getUniqueId());
    }

    // ---------- blokady przed zalogowaniem ----------

    @Subscribe
    public void onServerSwitch(ServerPreConnectEvent e) {
        if (pending.contains(e.getPlayer().getUniqueId())
                && !e.getOriginalServer().getServerInfo().getName().equals(lobby)) {
            e.setResult(ServerPreConnectEvent.ServerResult.denied());
        }
    }

    @Subscribe
    public void onChat(PlayerChatEvent e) {
        if (pending.contains(e.getPlayer().getUniqueId())) {
            e.setResult(PlayerChatEvent.ChatResult.denied());
        }
    }

    @Subscribe
    public void onCommand(CommandExecuteEvent e) {
        if (e.getCommandSource() instanceof Player p && pending.contains(p.getUniqueId())) {
            String cmd = e.getCommand().split(" ")[0].toLowerCase(Locale.ROOT);
            if (!cmd.equals("login") && !cmd.equals("register")) {
                e.setResult(CommandExecuteEvent.CommandResult.denied());
            }
        }
    }

    // ---------- komendy ----------

    private interface Handler {
        void run(Player player, String[] args);
    }

    private void register(String name, Handler handler) {
        SimpleCommand command = invocation -> {
            CommandSource source = invocation.source();
            if (!(source instanceof Player p)) return;
            if (!busy.add(p.getUniqueId())) return;
            // hashowanie poza watkiem sieciowym
            server.getScheduler().buildTask(this, () -> {
                try {
                    handler.run(p, invocation.arguments());
                } finally {
                    busy.remove(p.getUniqueId());
                }
            }).schedule();
        };
        server.getCommandManager().register(
                server.getCommandManager().metaBuilder(name).plugin(this).build(), command);
    }

    private void registerCommand(Player p, String[] args) {
        if (!pending.contains(p.getUniqueId()) || accounts.containsKey(p.getUsername().toLowerCase(Locale.ROOT))) {
            p.sendMessage(red("Masz juz konto lub jestes zalogowany."));
        } else if (args.length != 2 || !args[0].equals(args[1]) || args[0].length() < 6) {
            p.sendMessage(red("Uzycie: /register <haslo> <haslo> (min. 6 znakow)"));
        } else {
            save(new Account(p.getUsername(), false, hash(args[0])));
            done(p, "Zarejestrowano i zalogowano.");
        }
    }

    private void loginCommand(Player p, String[] args) {
        Account a = accounts.get(p.getUsername().toLowerCase(Locale.ROOT));
        if (!pending.contains(p.getUniqueId()) || a == null || args.length != 1) {
            p.sendMessage(red("Uzycie: /login <haslo> (lub najpierw /register)"));
        } else if (checkPassword(p, args[0], a)) {
            done(p, "Zalogowano.");
        }
    }

    private void changePasswordCommand(Player p, String[] args) {
        Account a = accounts.get(p.getUsername().toLowerCase(Locale.ROOT));
        if (pending.contains(p.getUniqueId()) || p.isOnlineMode() || a == null) {
            p.sendMessage(red("Niedostepne."));
        } else if (args.length != 2 || args[1].length() < 6) {
            p.sendMessage(red("Uzycie: /changepassword <stare> <nowe> (min. 6 znakow)"));
        } else if (checkPassword(p, args[0], a)) {
            save(new Account(a.name(), false, hash(args[1])));
            p.sendMessage(Component.text("Haslo zmienione.", NamedTextColor.GREEN));
        }
    }

    private void done(Player p, String message) {
        pending.remove(p.getUniqueId());
        p.sendMessage(Component.text(message, NamedTextColor.GREEN));
        server.getServer(afterLogin).ifPresent(s -> p.createConnectionRequest(s).fireAndForget());
    }

    private boolean checkPassword(Player p, String password, Account a) {
        String ip = p.getRemoteAddress().getAddress().getHostAddress();
        if (fails.getOrDefault(ip, 0) >= 5) {
            p.disconnect(red("Za duzo blednych hasel. Odczekaj 5 minut."));
            return false;
        }
        String[] parts = a.hash().split(":");
        boolean ok = MessageDigest.isEqual(Base64.getDecoder().decode(parts[1]),
                pbkdf2(password, Base64.getDecoder().decode(parts[0])));
        if (ok) {
            fails.remove(ip);
        } else {
            if (fails.merge(ip, 1, Integer::sum) == 5) {
                server.getScheduler().buildTask(this, () -> fails.remove(ip)).delay(5, TimeUnit.MINUTES).schedule();
            }
            p.sendMessage(red("Zle haslo."));
        }
        return ok;
    }

    private static String hash(String password) {
        byte[] salt = new byte[16];
        new SecureRandom().nextBytes(salt);
        return Base64.getEncoder().encodeToString(salt) + ":"
                + Base64.getEncoder().encodeToString(pbkdf2(password, salt));
    }

    private static byte[] pbkdf2(String password, byte[] salt) {
        try {
            return SecretKeyFactory.getInstance("PBKDF2WithHmacSHA512")
                    .generateSecret(new PBEKeySpec(password.toCharArray(), salt, 210_000, 256)).getEncoded();
        } catch (java.security.GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }

    private static Component red(String s) {
        return Component.text(s, NamedTextColor.RED);
    }
}
