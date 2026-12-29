package pl.dualauth;

import org.bukkit.configuration.ConfigurationSection;
import org.bukkit.configuration.file.YamlConfiguration;

import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;
import java.io.File;
import java.io.IOException;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Base64;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

final class Accounts {
    record Account(String name, String hash, boolean premium) {}

    private final File file;
    private final Map<String, Account> accounts = new ConcurrentHashMap<>();

    Accounts(File file) {
        this.file = file;
        YamlConfiguration yml = new YamlConfiguration();
        if (file.exists()) {
            try {
                yml.load(file);
            } catch (Exception e) {
                // nie wolno wystartowac z pusta baza, bo kazdy moglby przejac konta
                throw new IllegalStateException("Uszkodzony plik " + file, e);
            }
        }
        for (String key : yml.getKeys(false)) {
            ConfigurationSection s = yml.getConfigurationSection(key);
            accounts.put(key, new Account(s.getString("name"), s.getString("hash"), s.getBoolean("premium")));
        }
    }

    Account get(String name) {
        return accounts.get(name.toLowerCase(Locale.ROOT));
    }

    void put(Account a) {
        accounts.put(a.name().toLowerCase(Locale.ROOT), a);
        save();
    }

    boolean remove(String name) {
        boolean removed = accounts.remove(name.toLowerCase(Locale.ROOT)) != null;
        if (removed) save();
        return removed;
    }

    private synchronized void save() {
        YamlConfiguration yml = new YamlConfiguration();
        accounts.forEach((key, a) -> {
            yml.set(key + ".name", a.name());
            yml.set(key + ".hash", a.hash());
            yml.set(key + ".premium", a.premium());
        });
        try {
            yml.save(file);
        } catch (IOException e) {
            throw new IllegalStateException("Nie mozna zapisac " + file, e);
        }
    }

    static String hash(String password) {
        byte[] salt = new byte[16];
        new SecureRandom().nextBytes(salt);
        return Base64.getEncoder().encodeToString(salt) + ":"
                + Base64.getEncoder().encodeToString(pbkdf2(password, salt));
    }

    static boolean matches(String password, String stored) {
        String[] parts = stored.split(":");
        byte[] salt = Base64.getDecoder().decode(parts[0]);
        return MessageDigest.isEqual(Base64.getDecoder().decode(parts[1]), pbkdf2(password, salt));
    }

    private static byte[] pbkdf2(String password, byte[] salt) {
        try {
            PBEKeySpec spec = new PBEKeySpec(password.toCharArray(), salt, 210_000, 256);
            return SecretKeyFactory.getInstance("PBKDF2WithHmacSHA512").generateSecret(spec).getEncoded();
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }
}
