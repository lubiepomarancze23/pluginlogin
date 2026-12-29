package pl.dualauth;

import io.papermc.paper.event.player.AsyncChatEvent;
import net.kyori.adventure.text.Component;
import net.kyori.adventure.text.format.NamedTextColor;
import org.bukkit.Bukkit;
import org.bukkit.command.Command;
import org.bukkit.command.CommandSender;
import org.bukkit.entity.Player;
import org.bukkit.event.Cancellable;
import org.bukkit.event.EventHandler;
import org.bukkit.event.EventPriority;
import org.bukkit.event.Listener;
import org.bukkit.event.block.BlockBreakEvent;
import org.bukkit.event.block.BlockPlaceEvent;
import org.bukkit.event.entity.EntityDamageByEntityEvent;
import org.bukkit.event.entity.EntityDamageEvent;
import org.bukkit.event.entity.EntityPickupItemEvent;
import org.bukkit.event.entity.EntityTargetLivingEntityEvent;
import org.bukkit.event.entity.FoodLevelChangeEvent;
import org.bukkit.event.inventory.InventoryClickEvent;
import org.bukkit.event.inventory.InventoryOpenEvent;
import org.bukkit.event.player.*;
import org.bukkit.plugin.java.JavaPlugin;

import java.io.File;
import java.util.*;
import java.util.concurrent.ConcurrentHashMap;
import java.util.logging.Level;

public final class AuthPlugin extends JavaPlugin implements Listener {
    private Accounts accounts;
    private Handshake handshake;
    private final Set<UUID> pending = ConcurrentHashMap.newKeySet(); // niezalogowani
    private final Set<UUID> busy = new HashSet<>();             // trwa liczenie hasha
    private final Map<String, Integer> fails = new HashMap<>(); // IP -> bledne hasla
    private final Set<String> online = ConcurrentHashMap.newKeySet();

    private final Set<String> protectedNicks = ConcurrentHashMap.newKeySet();

    boolean isProtected(String name) {
        return protectedNicks.contains(name.toLowerCase(Locale.ROOT));
    }

    /** Wywolywac na glownym watku. Zbior czyta tez watek sieciowy. */
    private void refreshProtected() {
        Set<String> names = new HashSet<>();
        for (String n : getConfig().getStringList("protected-nicks")) names.add(n.toLowerCase(Locale.ROOT));
        for (org.bukkit.OfflinePlayer op : Bukkit.getOperators()) {
            if (op.getName() != null && op.getUniqueId().version() == 4) {
                names.add(op.getName().toLowerCase(Locale.ROOT));
            }
        }
        protectedNicks.addAll(names);
        protectedNicks.retainAll(names);
    }

    Accounts accounts() {
        return accounts;
    }

    @Override
    public void onEnable() {
        saveDefaultConfig();
        try {
            if (Bukkit.getOnlineMode()) {
                throw new IllegalStateException("Ustaw online-mode=false w server.properties");
            }
            accounts = new Accounts(new File(getDataFolder(), "accounts.yml"));
            refreshProtected();
            handshake = new Handshake(this);
            handshake.register();
        } catch (Exception e) {
            // bez pluginu serwer offline jest otwarty dla kazdego, wiec go zatrzymujemy
            getLogger().log(Level.SEVERE, "DualAuth nie wystartowal, zatrzymuje serwer", e);
            Bukkit.shutdown();
            return;
        }
        Bukkit.getPluginManager().registerEvents(this, this);
        Bukkit.getScheduler().runTaskTimer(this, this::refreshProtected, 200, 200);
    }

    @Override
    public void onDisable() {
        if (handshake == null) return;
        try {
            handshake.unregister();
        } catch (ReflectiveOperationException e) {
            getLogger().log(Level.WARNING, "Nie mozna usunac listenera", e);
        }
    }

    // ---------- wejscie / wyjscie ----------

    @EventHandler
    public void onPreLogin(AsyncPlayerPreLoginEvent e) {
        Accounts.Account a = accounts.get(e.getName());
        if (online.contains(e.getName().toLowerCase(Locale.ROOT))) {
            e.disallow(AsyncPlayerPreLoginEvent.Result.KICK_OTHER, red("Ten gracz jest juz na serwerze."));
        } else if (isProtected(e.getName()) && e.getUniqueId().version() != 4) {
            e.disallow(AsyncPlayerPreLoginEvent.Result.KICK_OTHER, red("Ten nick wymaga konta premium."));
        } else if (a != null && !a.premium() && !a.name().equals(e.getName())) {
            e.disallow(AsyncPlayerPreLoginEvent.Result.KICK_OTHER, red("Uzyj dokladnie nicku: " + a.name()));
        }
    }

    @EventHandler(priority = EventPriority.LOWEST)
    public void onJoin(PlayerJoinEvent e) {
        Player p = e.getPlayer();
        online.add(p.getName().toLowerCase(Locale.ROOT));
        if (isPremium(p)) {
            // zapamietujemy nick: od teraz tylko premium, takze przy auto-premium: false
            Accounts.Account a = accounts.get(p.getName());
            if (a == null || !a.premium()) {
                accounts.put(new Accounts.Account(p.getName(), a == null ? null : a.hash(), true));
            }
            p.sendMessage(green("Zalogowano jako gracz premium."));
            return;
        }
        pending.add(p.getUniqueId());
        p.sendMessage(yellow(accounts.get(p.getName()) == null
                ? "Zarejestruj sie: /register <haslo> <haslo>"
                : "Zaloguj sie: /login <haslo>"));
        Bukkit.getScheduler().runTaskLater(this, () -> {
            if (p.isOnline() && Bukkit.getPlayer(p.getUniqueId()) == p && pending.contains(p.getUniqueId())) {
                p.kick(red("Minal czas na logowanie."));
            }
        }, getConfig().getLong("login-timeout-seconds") * 20);
    }

    @EventHandler
    public void onQuit(PlayerQuitEvent e) {
        online.remove(e.getPlayer().getName().toLowerCase(Locale.ROOT));
        pending.remove(e.getPlayer().getUniqueId());
    }

    /** Offline UUID ma wersje 3, UUID z Mojang wersje 4. */
    private static boolean isPremium(Player p) {
        return p.getUniqueId().version() == 4;
    }

    // ---------- komendy z haslami (przechwytywane, zeby nie trafily do logow) ----------

    @EventHandler(priority = EventPriority.LOWEST)
    public void onCommandPreprocess(PlayerCommandPreprocessEvent e) {
        String[] parts = e.getMessage().substring(1).trim().split("\\s+");
        String cmd = parts[0].toLowerCase(Locale.ROOT).replaceFirst("^dualauth:", "");
        String[] args = Arrays.copyOfRange(parts, 1, parts.length);
        Player p = e.getPlayer();
        switch (cmd) {
            case "register" -> register(p, args);
            case "login" -> login(p, args);
            case "changepassword" -> changePassword(p, args);
            case "premium" -> premium(p, args);
            default -> {
                if (pending.contains(p.getUniqueId())) e.setCancelled(true);
                return;
            }
        }
        e.setCancelled(true);
    }

    private void register(Player p, String[] args) {
        if (!pending.contains(p.getUniqueId()) || accounts.get(p.getName()) != null) {
            p.sendMessage(red("Masz juz konto lub jestes zalogowany."));
        } else if (args.length != 2 || !args[0].equals(args[1])) {
            p.sendMessage(red("Uzycie: /register <haslo> <haslo> (takie same)"));
        } else if (args[0].length() < getConfig().getInt("min-password-length")) {
            p.sendMessage(red("Haslo jest za krotkie."));
        } else {
            async(p, () -> Accounts.hash(args[0]), hash -> {
                accounts.put(new Accounts.Account(p.getName(), hash, false));
                pending.remove(p.getUniqueId());
                p.sendMessage(green("Zarejestrowano i zalogowano."));
            });
        }
    }

    private void login(Player p, String[] args) {
        Accounts.Account a = accounts.get(p.getName());
        if (!pending.contains(p.getUniqueId())) {
            p.sendMessage(red("Jestes juz zalogowany."));
        } else if (a == null || args.length != 1) {
            p.sendMessage(red(a == null ? "Najpierw /register <haslo> <haslo>" : "Uzycie: /login <haslo>"));
        } else {
            async(p, () -> Accounts.matches(args[0], a.hash()), ok -> {
                if (ok) {
                    pending.remove(p.getUniqueId());
                    fails.remove(ip(p));
                    p.sendMessage(green("Zalogowano."));
                } else {
                    wrongPassword(p);
                }
            });
        }
    }

    private void changePassword(Player p, String[] args) {
        Accounts.Account a = accounts.get(p.getName());
        if (pending.contains(p.getUniqueId()) || isPremium(p) || a == null) {
            p.sendMessage(red("Niedostepne."));
        } else if (args.length != 2 || args[1].length() < getConfig().getInt("min-password-length")) {
            p.sendMessage(red("Uzycie: /changepassword <stare> <nowe> (nowe nie za krotkie)"));
        } else {
            async(p, () -> Accounts.matches(args[0], a.hash()) ? Accounts.hash(args[1]) : "", hash -> {
                if (hash.isEmpty()) {
                    wrongPassword(p);
                } else {
                    accounts.put(new Accounts.Account(a.name(), hash, false));
                    p.sendMessage(green("Haslo zmienione."));
                }
            });
        }
    }

    private void premium(Player p, String[] args) {
        Accounts.Account a = accounts.get(p.getName());
        if (pending.contains(p.getUniqueId()) || isPremium(p) || a == null) {
            p.sendMessage(red("Niedostepne."));
        } else if (args.length != 1) {
            p.sendMessage(yellow("UWAGA: tylko jesli masz kupione Minecraft na tym nicku. "
                    + "Zmieni sie UUID (nowy ekwipunek). Potwierdz: /premium <haslo>"));
        } else {
            async(p, () -> Accounts.matches(args[0], a.hash())
                    && handshake.isMojangName(p.getName()).join(), ok -> {
                if (ok) {
                    accounts.put(new Accounts.Account(a.name(), a.hash(), true));
                    p.kick(green("Konto ustawione jako premium. Wejdz ponownie."));
                } else {
                    p.sendMessage(red("Zle haslo albo nick nie istnieje w Mojang."));
                }
            });
        }
    }

    private void wrongPassword(Player p) {
        String ip = ip(p);
        if (fails.merge(ip, 1, Integer::sum) >= getConfig().getInt("max-attempts")) {
            p.kick(red("Za duzo blednych hasel."));
            Bukkit.getScheduler().runTaskLater(this, () -> fails.remove(ip), 20 * 60 * 5);
        } else {
            p.sendMessage(red("Zle haslo."));
        }
    }

    private static String ip(Player p) {
        return p.getAddress().getAddress().getHostAddress();
    }

    /** Liczy poza glownym watkiem, wynik obsluguje na glownym. */
    private <T> void async(Player p, java.util.function.Supplier<T> work, java.util.function.Consumer<T> done) {
        if (fails.getOrDefault(ip(p), 0) >= getConfig().getInt("max-attempts")) {
            p.kick(red("Za duzo blednych hasel. Odczekaj 5 minut."));
            return;
        }
        if (!busy.add(p.getUniqueId())) return;
        Bukkit.getScheduler().runTaskAsynchronously(this, () -> {
            T result = null;
            try {
                result = work.get();
            } catch (Exception ex) {
                getLogger().log(Level.WARNING, "Blad operacji dla " + p.getName(), ex);
            }
            T value = result;
            Bukkit.getScheduler().runTask(this, () -> {
                busy.remove(p.getUniqueId());
                if (!p.isOnline()) return;
                if (value == null) p.sendMessage(red("Blad, sprobuj ponownie."));
                else done.accept(value);
            });
        });
    }

    @Override
    public boolean onCommand(CommandSender sender, Command command, String label, String[] args) {
        if (!command.getName().equals("authadmin")) return true;
        if (args.length != 2 || !args[0].equalsIgnoreCase("unregister")) return false;
        Player target = Bukkit.getPlayerExact(args[1]);
        if (target != null) target.kick(red("Konto zostalo usuniete przez administratora."));
        sender.sendMessage(accounts.remove(args[1]) ? green("Usunieto konto.") : red("Nie ma takiego konta."));
        return true;
    }

    // ---------- blokady przed zalogowaniem ----------

    private void block(Cancellable e, org.bukkit.entity.Entity entity) {
        if (pending.contains(entity.getUniqueId())) e.setCancelled(true);
    }

    @EventHandler public void onMove(PlayerMoveEvent e) {
        if (e.hasChangedPosition()) block(e, e.getPlayer());
    }
    @EventHandler public void onChat(AsyncChatEvent e) { block(e, e.getPlayer()); }
    @EventHandler public void onInteract(PlayerInteractEvent e) { block(e, e.getPlayer()); }
    @EventHandler public void onInteractEntity(PlayerInteractEntityEvent e) { block(e, e.getPlayer()); }
    @EventHandler public void onDrop(PlayerDropItemEvent e) { block(e, e.getPlayer()); }
    @EventHandler public void onSwap(PlayerSwapHandItemsEvent e) { block(e, e.getPlayer()); }
    @EventHandler public void onBreak(BlockBreakEvent e) { block(e, e.getPlayer()); }
    @EventHandler public void onPlace(BlockPlaceEvent e) { block(e, e.getPlayer()); }
    @EventHandler public void onClick(InventoryClickEvent e) { block(e, e.getWhoClicked()); }
    @EventHandler public void onOpen(InventoryOpenEvent e) { block(e, e.getPlayer()); }
    @EventHandler public void onPickup(EntityPickupItemEvent e) { block(e, e.getEntity()); }
    @EventHandler public void onDamage(EntityDamageEvent e) { block(e, e.getEntity()); }
    @EventHandler public void onAttack(EntityDamageByEntityEvent e) { block(e, e.getDamager()); }
    @EventHandler public void onFood(FoodLevelChangeEvent e) { block(e, e.getEntity()); }
    @EventHandler public void onTarget(EntityTargetLivingEntityEvent e) {
        if (e.getTarget() != null) block(e, e.getTarget());
    }

    private static Component red(String s) { return Component.text(s, NamedTextColor.RED); }
    private static Component green(String s) { return Component.text(s, NamedTextColor.GREEN); }
    private static Component yellow(String s) { return Component.text(s, NamedTextColor.YELLOW); }
}
