package com.burp2api.handlers;

import static org.assertj.core.api.Assertions.assertThat;

import io.javalin.Javalin;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.net.http.WebSocket;
import java.util.List;
import java.util.concurrent.CompletionException;
import java.util.concurrent.CompletionStage;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

/**
 * The API serves captured traffic and drives Burp, so a web page open in the
 * operator's browser must not be able to reach it: WebSockets are not bound by
 * CORS, cross-site form posts need no preflight, and DNS rebinding turns a
 * loopback listener into a same-origin one. {@link ApiAccessGuard} is the single
 * gate for both HTTP routes and the WebSocket upgrade.
 */
class ApiAccessGuardTest {

    private static final String TOKEN = "unit-test-token";

    private Javalin app;
    private final HttpClient client = HttpClient.newHttpClient();

    private int start(ApiAccessGuard guard) {
        app = Javalin.create(c -> {
            c.showJavalinBanner = false;
            guard.configure(c);
        });
        guard.install(app);
        app.get("/health", ctx -> ctx.result("ok"));
        app.get("/data", ctx -> ctx.result("secret"));
        app.post("/data", ctx -> ctx.result("changed"));
        app.ws("/ws/stream", ws -> ws.onConnect(ctx -> ctx.send("hello")));
        app.start("127.0.0.1", 0);
        return app.port();
    }

    @AfterEach
    void stop() {
        if (app != null) {
            app.stop();
        }
    }

    private static ApiAccessGuard loopbackGuard(String token) {
        return new ApiAccessGuard("127.0.0.1", token, List.of(), List.of());
    }

    private HttpResponse<String> get(int port, String path, String... headers) throws Exception {
        HttpRequest.Builder b = HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + port + path)).GET();
        for (int i = 0; i < headers.length; i += 2) {
            b.header(headers[i], headers[i + 1]);
        }
        return client.send(b.build(), HttpResponse.BodyHandlers.ofString());
    }

    /** Returns the upgrade status: 101 when the socket opened, else the HTTP status. */
    private int wsStatus(int port, String... headers) throws Exception {
        WebSocket.Builder b = client.newWebSocketBuilder();
        for (int i = 0; i < headers.length; i += 2) {
            b.header(headers[i], headers[i + 1]);
        }
        try {
            WebSocket ws = b.buildAsync(URI.create("ws://127.0.0.1:" + port + "/ws/stream"),
                    new WebSocket.Listener() {
                        @Override
                        public CompletionStage<?> onText(WebSocket w, CharSequence d, boolean last) {
                            return null;
                        }
                    }).get(5, TimeUnit.SECONDS);
            ws.abort();
            return 101;
        } catch (java.util.concurrent.ExecutionException e) {
            Throwable cause = e.getCause() instanceof CompletionException ? e.getCause().getCause() : e.getCause();
            if (cause instanceof java.net.http.WebSocketHandshakeException h) {
                return h.getResponse().statusCode();
            }
            throw e;
        }
    }

    // ---- bearer token -------------------------------------------------------

    @Test
    void httpRouteRequiresTokenWhenConfigured() throws Exception {
        int port = start(loopbackGuard(TOKEN));
        assertThat(get(port, "/data").statusCode()).isEqualTo(401);
        assertThat(get(port, "/data", "Authorization", "Bearer wrong").statusCode()).isEqualTo(401);
        assertThat(get(port, "/data", "Authorization", "Bearer " + TOKEN).body()).isEqualTo("secret");
    }

    @Test
    void healthStaysOpenWithoutToken() throws Exception {
        int port = start(loopbackGuard(TOKEN));
        assertThat(get(port, "/health").statusCode()).isEqualTo(200);
    }

    @Test
    void webSocketUpgradeRequiresTokenWhenConfigured() throws Exception {
        int port = start(loopbackGuard(TOKEN));
        assertThat(wsStatus(port)).isEqualTo(401);
        assertThat(wsStatus(port, "Authorization", "Bearer wrong")).isEqualTo(401);
        assertThat(wsStatus(port, "Authorization", "Bearer " + TOKEN)).isEqualTo(101);
    }

    @Test
    void noTokenConfiguredMeansNoAuthentication() throws Exception {
        int port = start(loopbackGuard(""));
        assertThat(get(port, "/data").statusCode()).isEqualTo(200);
        assertThat(wsStatus(port)).isEqualTo(101);
    }

    // ---- browser-origin requests -------------------------------------------

    @Test
    void foreignOriginIsRejectedOnHttp() throws Exception {
        int port = start(loopbackGuard(""));
        assertThat(get(port, "/data", "Origin", "https://evil.example").statusCode()).isEqualTo(403);
        assertThat(get(port, "/data", "Origin", "null").statusCode()).isEqualTo(403);
    }

    @Test
    void foreignOriginIsRejectedOnWebSocketUpgrade() throws Exception {
        int port = start(loopbackGuard(""));
        // Javalin 5 answers every refused upgrade with 401, whatever status the gate chose.
        assertThat(wsStatus(port, "Origin", "https://evil.example")).isIn(401, 403);
    }

    @Test
    void sameOriginIsAllowed() throws Exception {
        int port = start(loopbackGuard(""));
        String self = "http://127.0.0.1:" + port;
        assertThat(get(port, "/data", "Origin", self).statusCode()).isEqualTo(200);
        assertThat(wsStatus(port, "Origin", self)).isEqualTo(101);
    }

    @Test
    void configuredOriginIsAllowed() throws Exception {
        int port = start(new ApiAccessGuard("127.0.0.1", "", List.of(), List.of("https://tool.example")));
        assertThat(get(port, "/data", "Origin", "https://tool.example").statusCode()).isEqualTo(200);
        assertThat(get(port, "/data", "Origin", "https://evil.example").statusCode()).isEqualTo(403);
    }

    @Test
    void crossSiteFetchMetadataIsRejectedEvenWithoutOrigin() throws Exception {
        // A no-cors GET (<img src>, navigation) carries no Origin but does carry Sec-Fetch-Site.
        int port = start(loopbackGuard(""));
        assertThat(get(port, "/data", "Sec-Fetch-Site", "cross-site").statusCode()).isEqualTo(403);
        assertThat(get(port, "/data", "Sec-Fetch-Site", "same-site").statusCode()).isEqualTo(403);
        assertThat(get(port, "/data", "Sec-Fetch-Site", "same-origin").statusCode()).isEqualTo(200);
        assertThat(get(port, "/data", "Sec-Fetch-Site", "none").statusCode()).isEqualTo(200);
    }

    // ---- Host allowlist (DNS rebinding) -------------------------------------

    @Test
    void hostAllowlistForLoopbackBind() {
        ApiAccessGuard guard = loopbackGuard("");
        assertThat(guard.isAllowedHost("127.0.0.1:7850")).isTrue();
        assertThat(guard.isAllowedHost("localhost:7850")).isTrue();
        assertThat(guard.isAllowedHost("LOCALHOST")).isTrue();
        assertThat(guard.isAllowedHost("[::1]:7850")).isTrue();
        assertThat(guard.isAllowedHost("rebind.evil.example:7850")).isFalse();
        assertThat(guard.isAllowedHost("127.0.0.1.evil.example")).isFalse();
        assertThat(guard.isAllowedHost(null)).isFalse();
        assertThat(guard.isAllowedHost("")).isFalse();
    }

    @Test
    void hostAllowlistAcceptsBindAddressAndConfiguredNames() {
        ApiAccessGuard guard = new ApiAccessGuard("10.0.0.5", "", List.of("burp.lab"), List.of());
        assertThat(guard.isAllowedHost("10.0.0.5:7850")).isTrue();
        assertThat(guard.isAllowedHost("burp.lab:7850")).isTrue();
        assertThat(guard.isAllowedHost("localhost:7850")).isTrue();
        assertThat(guard.isAllowedHost("other.lab:7850")).isFalse();
    }

    @Test
    void wildcardBindWithoutConfiguredNamesCannotValidateHost() {
        // Bound to every interface with no allowlist, the reachable names are unknown.
        ApiAccessGuard guard = new ApiAccessGuard("0.0.0.0", TOKEN, List.of(), List.of());
        assertThat(guard.isAllowedHost("anything.example:7850")).isTrue();
        ApiAccessGuard pinned = new ApiAccessGuard("0.0.0.0", TOKEN, List.of("burp.lab"), List.of());
        assertThat(pinned.isAllowedHost("anything.example:7850")).isFalse();
        assertThat(pinned.isAllowedHost("burp.lab")).isTrue();
    }

    @Test
    void rebindingHostIsRejectedOnHttp() throws Exception {
        int port = start(loopbackGuard(""));
        // java.net.http refuses to override Host, so speak HTTP/1.1 directly.
        try (java.net.Socket s = new java.net.Socket("127.0.0.1", port)) {
            s.getOutputStream().write(("GET /data HTTP/1.1\r\nHost: rebind.evil.example:" + port
                    + "\r\nConnection: close\r\n\r\n").getBytes(java.nio.charset.StandardCharsets.US_ASCII));
            String response = new String(s.getInputStream().readAllBytes(), java.nio.charset.StandardCharsets.UTF_8);
            assertThat(response).startsWith("HTTP/1.1 403");
            assertThat(response).doesNotContain("secret");
        }
    }
}
