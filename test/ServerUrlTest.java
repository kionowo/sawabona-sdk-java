package dev.sawabona.sdk;

import java.nio.file.Files;
import java.nio.file.Path;

/**
 * The licence key is not handed to a transport that does not protect it.
 *
 * <p>The key travels in the body of every challenge and validate, so
 * {@code http://} publishes it to anyone on the path. It was accepted silently.
 * {@code https://} is now the only scheme a client is built on; a local engine
 * during development is reached through an opt-in that is named, is limited to
 * loopback, and is refused whenever SAWABONA_ENVIRONMENT says production.
 *
 * <p>Standalone: nothing here makes a request, so no native kernel is used.
 */
public final class ServerUrlTest {

    private static int fails = 0;

    private static void check(boolean cond, String msg) {
        if (cond) System.out.println("  ok: " + msg);
        else { System.out.println("  FAIL: " + msg); fails++; }
    }

    private static Client.Config cfg(Path dir, String url) {
        Client.Config c = new Client.Config();
        c.serverUrl = url;
        c.licenseKey = "SERVER-URL-TEST-KEY";
        c.productSlug = "demo";
        c.cacheDir = dir.toString();
        c.allowUnsignedFallback = true; // not what is under test here
        return c;
    }

    /** The refusal message, or null when construction succeeded. */
    private static String refusalFor(Client.Config c) {
        try {
            new Client(c);
            return null;
        } catch (SawabonaException e) {
            return e.getMessage();
        }
    }

    public static void main(String[] args) throws Exception {
        System.out.println("the server URL must protect the licence key:");
        Path dir = Files.createTempDirectory("sawabona-java-server-url");

        String r = refusalFor(cfg(dir, "http://license.example.com"));
        check(r != null && r.contains("must use https"), "plain http is refused");

        Client.Config ok = cfg(dir, "https://license.example.com/");
        check(refusalFor(ok) == null, "https is accepted");
        check("https://license.example.com".equals(ok.serverUrl), "the trailing slash is stripped");

        for (String url : new String[]{"http://127.0.0.1:8080/", "http://localhost:8080"}) {
            check(refusalFor(cfg(dir, url)) != null, url + " needs the development opt-in");
            Client.Config c = cfg(dir, url);
            c.allowInsecureHttp = true;
            check(refusalFor(c) == null, url + " is accepted with the opt-in");
        }

        Client.Config lan = cfg(dir, "http://192.168.1.10:8080");
        lan.allowInsecureHttp = true;
        r = refusalFor(lan);
        check(r != null && r.contains("loopback"), "the opt-in does not reach off the machine");

        // Production is read from the environment, so this asks the guard
        // directly — a child process with SAWABONA_ENVIRONMENT set would be the
        // only other way, and it tests nothing more.
        String prodRefusal = null;
        try {
            Client.checkServerUrl("http://127.0.0.1:8080", true, true);
        } catch (SawabonaException e) {
            prodRefusal = e.getMessage();
        }
        check(prodRefusal != null && prodRefusal.contains("development-only"),
                "the opt-in is refused in production");

        r = refusalFor(cfg(dir, "ftp://license.example.com"));
        check(r != null && r.contains("scheme must be https"), "another scheme is refused");

        r = refusalFor(cfg(dir, "license.example.com"));
        check(r != null && r.contains("absolute URL"), "a url with no scheme is refused");

        // `a@b` is host `b` with user `a`, which is the opposite of how it
        // reads — and credentials in a URL reach logs and proxies besides.
        for (String url : new String[]{
                "https://127.0.0.1@evil.example/",
                "https://evil.example@127.0.0.1/",
                "http://127.0.0.1@evil.example/",
                "http://evil.example@127.0.0.1/",
                "https://user:password@license.example.com/",
                "https://user@license.example.com/",
        }) {
            Client.Config c = cfg(dir, url);
            c.allowInsecureHttp = true;
            String refusal = refusalFor(c);
            check(refusal != null && refusal.contains("user information"),
                    "user information is refused: " + url);
        }

        // A name that resolves to 127.0.0.1 is still a name. It used to pass:
        // the check called InetAddress.getByName, so the policy was decided by
        // whoever owns the zone — and by whatever it answers NEXT time, since
        // the name is resolved again when the request is made.
        for (String url : new String[]{
                "http://localtest.me:8080",          // a real zone answering 127.0.0.1
                "http://127.0.0.1.nip.io:8080",
                "http://loopback.example:8080",
                "http://localhost.evil.example:8080",
                "http://notlocalhost:8080",
        }) {
            Client.Config c = cfg(dir, url);
            c.allowInsecureHttp = true;
            String refusal = refusalFor(c);
            check(refusal != null && refusal.contains("loopback"),
                    "a DNS name is not a loopback address: " + url);
        }

        // The whole 127/8 block and ::1, parsed rather than looked up.
        for (String url : new String[]{
                "http://127.0.0.1:1", "http://127.9.9.9:1", "http://[::1]:1",
        }) {
            Client.Config c = cfg(dir, url);
            c.allowInsecureHttp = true;
            check(refusalFor(c) == null, "a loopback address is accepted: " + url);
        }
        for (String url : new String[]{
                "http://192.168.1.10:1", "http://10.0.0.1:1", "http://[::2]:1", "http://0.0.0.0:1",
        }) {
            Client.Config c = cfg(dir, url);
            c.allowInsecureHttp = true;
            check(refusalFor(c) != null, "an address off this machine is refused: " + url);
        }

        Client.Config upper = cfg(dir, "http://LOCALHOST:8080");
        upper.allowInsecureHttp = true;
        check(refusalFor(upper) == null, "localhost is accepted whatever its case");

        if (fails > 0) { System.out.println("FAILED (" + fails + ")"); System.exit(1); }
        System.out.println("all passed");
    }
}
