package pl.dualauth;

import io.netty.channel.Channel;
import io.netty.channel.ChannelHandlerContext;
import io.netty.channel.ChannelInboundHandlerAdapter;
import net.kyori.adventure.key.Key;

import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.lang.reflect.Proxy;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.security.KeyPair;
import java.time.Duration;
import java.util.concurrent.CompletableFuture;
import java.util.logging.Level;

/**
 * Serwer dziala w trybie offline. Dla graczy premium odtwarzamy poczatek logowania online
 * (zadanie szyfrowania), a reszte (klucz, weryfikacja sesji w Mojang) robi juz sam serwer.
 * Korzysta z wewnetrznych klas serwera, wiec jest przypiete do wersji 1.21.4.
 */
final class Handshake {
    private static final String LOGIN = "net.minecraft.server.network.ServerLoginPacketListenerImpl";
    private static final String HELLO_IN = "net.minecraft.network.protocol.login.ServerboundHelloPacket";

    private final AuthPlugin plugin;
    private final Key key;
    private final HttpClient http = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(5)).build();

    private final Class<?> loginClass, helloIn, packetClass, componentClass;
    private final Field stateField, nameField, challengeField;
    private final Object stateKey, server;

    Handshake(AuthPlugin plugin) throws ReflectiveOperationException {
        this.plugin = plugin;
        this.key = Key.key("dualauth", "handshake");
        loginClass = Class.forName(LOGIN);
        helloIn = Class.forName(HELLO_IN);
        packetClass = Class.forName("net.minecraft.network.protocol.Packet");
        componentClass = Class.forName("net.minecraft.network.chat.Component");
        stateField = field("state");
        nameField = field("requestedUsername");
        challengeField = field("challenge");
        stateKey = enumValue(stateField.getType(), "KEY");
        server = Class.forName("net.minecraft.server.MinecraftServer").getMethod("getServer").invoke(null);
    }

    private Field field(String name) throws NoSuchFieldException {
        Field f = loginClass.getDeclaredField(name);
        f.setAccessible(true);
        return f;
    }

    private static Object enumValue(Class<?> type, String name) {
        for (Object o : type.getEnumConstants()) {
            if (((Enum<?>) o).name().equals(name)) return o;
        }
        throw new IllegalStateException("Brak stanu " + name);
    }

    void register() throws ReflectiveOperationException {
        Class<?> holder = Class.forName("io.papermc.paper.network.ChannelInitializeListenerHolder");
        Class<?> listener = Class.forName("io.papermc.paper.network.ChannelInitializeListener");
        Object proxy = Proxy.newProxyInstance(listener.getClassLoader(), new Class<?>[]{listener}, (self, method, args) -> {
            switch (method.getName()) {
                case "afterInitChannel" -> {
                    Channel channel = (Channel) args[0];
                    channel.pipeline().addBefore("packet_handler", "dualauth", new Interceptor());
                    return null;
                }
                case "equals" -> { return self == args[0]; }
                case "hashCode" -> { return System.identityHashCode(self); }
                default -> { return "DualAuth"; }
            }
        });
        holder.getMethod("addListener", Key.class, listener).invoke(null, key, proxy);
    }

    void unregister() throws ReflectiveOperationException {
        Class.forName("io.papermc.paper.network.ChannelInitializeListenerHolder")
                .getMethod("removeListener", Key.class).invoke(null, key);
    }

    /** true = nick istnieje w Mojang. Blad API konczy future wyjatkiem. */
    CompletableFuture<Boolean> isMojangName(String name) {
        HttpRequest request = HttpRequest.newBuilder(URI.create("https://api.mojang.com/users/profiles/minecraft/" + name))
                .timeout(Duration.ofSeconds(8)).build();
        return http.sendAsync(request, HttpResponse.BodyHandlers.discarding()).thenApply(response -> {
            int code = response.statusCode();
            if (code == 200) return true;
            if (code == 204 || code == 404) return false;
            throw new IllegalStateException("Mojang API: HTTP " + code);
        });
    }

    private CompletableFuture<Boolean> needsPremium(String name) {
        if (plugin.isProtected(name)) return CompletableFuture.completedFuture(true);
        Accounts.Account account = plugin.accounts().get(name);
        if (account != null) return CompletableFuture.completedFuture(account.premium());
        if (!plugin.getConfig().getBoolean("auto-premium")) return CompletableFuture.completedFuture(false);
        return isMojangName(name);
    }

    private final class Interceptor extends ChannelInboundHandlerAdapter {
        @Override
        public void channelRead(ChannelHandlerContext ctx, Object msg) throws Exception {
            if (!helloIn.isInstance(msg)) {
                ctx.fireChannelRead(msg);
                return;
            }
            String name = (String) helloIn.getMethod("name").invoke(msg);
            if (!name.matches("[A-Za-z0-9_]{3,16}")) {
                kick(ctx, "Niedozwolony nick (3-16 znakow: litery, cyfry, _).");
                return;
            }
            needsPremium(name).whenComplete((premium, error) -> ctx.executor().execute(() -> {
                try {
                    if (error != null) {
                        plugin.getLogger().log(Level.WARNING, "Nie mozna sprawdzic nicku " + name, error);
                        kick(ctx, "Nie mozna teraz sprawdzic konta. Sprobuj za chwile.");
                    } else if (premium) {
                        startEncryption(ctx, name);
                    } else {
                        ctx.fireChannelRead(msg);
                    }
                } catch (Exception e) {
                    plugin.getLogger().log(Level.SEVERE, "Blad logowania " + name, e);
                    ctx.close();
                }
            }));
        }
    }

    private void startEncryption(ChannelHandlerContext ctx, String name) throws ReflectiveOperationException {
        Object connection = ctx.pipeline().get("packet_handler");
        Object listener = connection.getClass().getMethod("getPacketListener").invoke(connection);
        if (!loginClass.isInstance(listener)) {
            ctx.close();
            return;
        }
        nameField.set(listener, name);
        stateField.set(listener, stateKey);

        KeyPair pair = (KeyPair) server.getClass().getMethod("getKeyPair").invoke(server);
        Object packet = Class.forName("net.minecraft.network.protocol.login.ClientboundHelloPacket")
                .getConstructor(String.class, byte[].class, byte[].class, boolean.class)
                .newInstance("", pair.getPublic().getEncoded(), challengeField.get(listener), true);
        send(connection, packet);
    }

    private void send(Object connection, Object packet) throws ReflectiveOperationException {
        Method send = connection.getClass().getMethod("send", packetClass);
        send.invoke(connection, packet);
    }

    private void kick(ChannelHandlerContext ctx, String reason) throws ReflectiveOperationException {
        Object connection = ctx.pipeline().get("packet_handler");
        Object text = componentClass.getMethod("literal", String.class).invoke(null, reason);
        Object packet = Class.forName("net.minecraft.network.protocol.login.ClientboundLoginDisconnectPacket")
                .getConstructor(componentClass).newInstance(text);
        send(connection, packet);
        ctx.close();
    }
}
