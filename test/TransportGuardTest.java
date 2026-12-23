package dev.sawabona.sdk;

import java.io.IOException;
import java.io.InputStream;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.file.Files;
import java.nio.file.Path;

/**
 * The development loopback mode must ignore a system proxy.
 *
 * <p>{@code allowInsecureHttp} says "this machine only", and a proxy quietly
 * undoes that. Java's default selector bypasses loopback through
 * {@code http.nonProxyHosts} — but that is a default somebody can empty, and
 * with it emptied a request to {@code http://127.0.0.1} goes to the proxy, so
 * the licence key leaves for whatever host the proxy runs on. The address being
 * local says nothing about the route taken to it.
 *
 * <p>The proxy here is a real socket. What it must never see is a request: not
 * the challenge or the validate, whose bodies carry the key, and not the usage
 * call, whose {@code Authorization} header carries the token.
 *
 * <p>Standalone: nothing reaches an engine, so no native kernel is used.
 */
public final class TransportGuardTest {

    private static int fails = 0;

    private static void check(boolean cond, String msg) {
        if (cond) System.out.println("  ok: " + msg);
        else { System.out.println("  FAIL: " + msg); fails++; }
    }

    /** The first request line the proxy received, or null when it saw nothing. */
    private static String watchProxy(ServerSocket proxy) {
        try {
            proxy.setSoTimeout(2000);
            try (Socket s = proxy.accept(); InputStream in = s.getInputStream()) {
                byte[] buf = new byte[512];
                int n = in.read(buf);
                String text = new String(buf, 0, Math.max(n, 0));
                int end = text.indexOf('\r');
                return end > 0 ? text.substring(0, end) : text;
            }
        } catch (IOException e) {
            return null;   // nothing connected within the window
        }
    }

    public static void main(String[] args) throws Exception {
        System.out.println("the development loopback mode ignores a system proxy:");

        try (ServerSocket proxy = new ServerSocket(0, 4, InetAddress.getLoopbackAddress())) {
            // A proxy that is configured AND whose bypass list is empty — the
            // state this guard exists for.
            System.setProperty("http.proxyHost", "127.0.0.1");
            System.setProperty("http.proxyPort", Integer.toString(proxy.getLocalPort()));
            System.setProperty("http.nonProxyHosts", "");

            Thread watcher = new Thread(() -> {
                String line = watchProxy(proxy);
                if (line != null) {
                    System.out.println("        the proxy saw: " + line);
                    fails++;
                }
            });
            watcher.start();

            Path dir = Files.createTempDirectory("sawabona-java-transport");
            Client.Config cfg = new Client.Config();
            cfg.serverUrl = "http://127.0.0.1:9";   // nothing answers here
            cfg.allowInsecureHttp = true;
            cfg.licenseKey = "TRANSPORT-GUARD-KEY";
            cfg.productSlug = "demo";
            cfg.cacheDir = dir.toString();
            cfg.retryAttempts = 1;
            cfg.timeoutSeconds = 2;
            cfg.allowUnsignedFallback = true;
            Client c = new Client(cfg);

            // Every outcome is fine; what is under test is where the bytes went.
            try { c.validate(); } catch (Exception ignored) { }
            try { c.trackUsage("api_call", 1, null); } catch (Exception ignored) { }

            watcher.join(4000);
            check(fails == 0, "the proxy received nothing");

            System.clearProperty("http.proxyHost");
            System.clearProperty("http.proxyPort");
            System.clearProperty("http.nonProxyHosts");
            SawabonaTest.deleteRecursive(dir);
        }

        if (fails > 0) { System.out.println("FAILED (" + fails + ")"); System.exit(1); }
        System.out.println("all passed");
    }
}
