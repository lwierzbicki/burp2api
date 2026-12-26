package com.burp2api.handlers;

import io.javalin.Javalin;
import io.javalin.config.JavalinConfig;
import io.javalin.http.ForbiddenResponse;
import io.javalin.http.HttpResponseException;
import io.javalin.http.UnauthorizedResponse;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Collection;
import java.util.HashSet;
import java.util.Locale;
import java.util.Set;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * Single access gate for every HTTP route and the WebSocket upgrade.
 *
 * <p>Three independent checks, in order:
 * <ol>
 *   <li><b>Host allowlist</b> - defeats DNS rebinding. The {@code Host} header must name
 *       loopback, the bind address, or a configured name. When the API is bound to a
 *       wildcard address and no names are configured the reachable names are unknown,
 *       so the check is skipped (a token is the control there).</li>
 *   <li><b>Browser origin</b> - defeats cross-site requests from a page open in the
 *       operator's browser. A request carrying an {@code Origin} must be same-origin or
 *       on the configured allowlist; a request whose {@code Sec-Fetch-Site} is
 *       {@code cross-site}/{@code same-site} is refused. Non-browser clients send
 *       neither header and are unaffected.</li>
 *   <li><b>Bearer token</b> - when configured, required everywhere except
 *       {@code /health}.</li>
 * </ol>
 */
public final class ApiAccessGuard {

    private static final Logger logger = LoggerFactory.getLogger(ApiAccessGuard.class);
    private static final Set<String> LOOPBACK_NAMES = Set.of("localhost", "127.0.0.1", "::1");
    private static final Set<String> WILDCARD_BINDS = Set.of("0.0.0.0", "::", "0:0:0:0:0:0:0:0");

    private final String expectedAuthorization;
    private final Set<String> allowedHosts = new HashSet<>();
    private final Set<String> allowedOrigins = new HashSet<>();
    private final boolean hostCheckEnabled;

    public ApiAccessGuard(String bindHost, String token,
                          Collection<String> extraAllowedHosts, Collection<String> extraAllowedOrigins) {
        this.expectedAuthorization = token == null || token.isEmpty() ? null : "Bearer " + token;

        String bind = normalizeHostName(bindHost == null ? "" : bindHost);
        boolean wildcard = WILDCARD_BINDS.contains(bind);
        allowedHosts.addAll(LOOPBACK_NAMES);
        if (!bind.isEmpty() && !wildcard) {
            allowedHosts.add(bind);
        }
        boolean configured = false;
        if (extraAllowedHosts != null) {
            for (String h : extraAllowedHosts) {
                if (h != null && !h.isBlank()) {
                    allowedHosts.add(normalizeHostName(hostOf(h.trim())));
                    configured = true;
                }
            }
        }
        this.hostCheckEnabled = !wildcard || configured;

        if (extraAllowedOrigins != null) {
            for (String o : extraAllowedOrigins) {
                if (o != null && !o.isBlank()) {
                    allowedOrigins.add(normalizeOrigin(o.trim()));
                }
            }
        }
    }

    public boolean isAuthEnabled() {
        return expectedAuthorization != null;
    }

    public boolean isHostCheckEnabled() {
        return hostCheckEnabled;
    }

    /**
     * Gates the WebSocket upgrade. Javalin does not run HTTP before-handlers on an
     * upgrade request, but it does consult the access manager, which can answer with a
     * plain HTTP error before the socket is ever opened. Call from {@code Javalin.create}.
     */
    public void configure(JavalinConfig javalinConfig) {
        javalinConfig.accessManager((handler, ctx, routeRoles) -> {
            try {
                check(ctx.path(), ctx.header("Host"), ctx.header("Origin"),
                        ctx.header("Sec-Fetch-Site"), ctx.header("Authorization"));
            } catch (HttpResponseException e) {
                ctx.status(e.getStatus()).result(e.getMessage());
                return;
            }
            handler.handle(ctx);
        });
    }

    /** Gates every HTTP request, matched or not. Call before registering routes. */
    public void install(Javalin app) {
        app.before(ctx -> check(ctx.path(), ctx.header("Host"), ctx.header("Origin"),
                ctx.header("Sec-Fetch-Site"), ctx.header("Authorization")));
    }

    /** Throws the matching HTTP error when the request must not be served. */
    void check(String path, String host, String origin, String secFetchSite, String authorization) {
        if (!isAllowedHost(host)) {
            logger.warn("Rejected request with disallowed Host header: {}", host);
            throw new ForbiddenResponse("Host header not allowed. Add the name to BURP2API_ALLOWED_HOSTS.");
        }
        if (!isAllowedOrigin(origin, host) || !isAllowedFetchSite(secFetchSite, origin)) {
            logger.warn("Rejected cross-origin request (Origin: {}, Sec-Fetch-Site: {})", origin, secFetchSite);
            throw new ForbiddenResponse("Cross-origin request refused. Add the origin to BURP2API_ALLOWED_ORIGINS.");
        }
        if (expectedAuthorization != null && !"/health".equals(path)
                && !constantTimeEquals(authorization, expectedAuthorization)) {
            throw new UnauthorizedResponse(
                    "Missing or invalid bearer token. Provide 'Authorization: Bearer <BURP2API_TOKEN>'.");
        }
    }

    boolean isAllowedHost(String hostHeader) {
        if (!hostCheckEnabled) {
            return true;
        }
        if (hostHeader == null || hostHeader.isBlank()) {
            return false;
        }
        return allowedHosts.contains(normalizeHostName(hostOf(hostHeader.trim())));
    }

    boolean isAllowedOrigin(String origin, String hostHeader) {
        if (origin == null) {
            return true;
        }
        String normalized = normalizeOrigin(origin.trim());
        if (allowedOrigins.contains(normalized)) {
            return true;
        }
        if (hostHeader == null) {
            return false;
        }
        // Same-origin: the page was served by this API (e.g. the bundled docs UI).
        String self = hostHeader.trim().toLowerCase(Locale.ROOT);
        return normalized.equals("http://" + self) || normalized.equals("https://" + self);
    }

    boolean isAllowedFetchSite(String secFetchSite, String origin) {
        if (secFetchSite == null) {
            return true;
        }
        String v = secFetchSite.trim().toLowerCase(Locale.ROOT);
        if (v.equals("same-origin") || v.equals("none")) {
            return true;
        }
        // cross-site / same-site are acceptable only for an explicitly allowlisted origin.
        return origin != null && allowedOrigins.contains(normalizeOrigin(origin.trim()));
    }

    /** Strips the port from a Host header value, keeping IPv6 literals intact. */
    private static String hostOf(String hostHeader) {
        if (hostHeader.startsWith("[")) {
            int end = hostHeader.indexOf(']');
            return end > 0 ? hostHeader.substring(1, end) : hostHeader;
        }
        int colon = hostHeader.lastIndexOf(':');
        // A bare IPv6 literal has several colons and no port.
        if (colon > 0 && hostHeader.indexOf(':') == colon) {
            return hostHeader.substring(0, colon);
        }
        return hostHeader;
    }

    private static String normalizeHostName(String host) {
        String h = host.toLowerCase(Locale.ROOT);
        if (h.startsWith("[") && h.endsWith("]")) {
            h = h.substring(1, h.length() - 1);
        }
        return h.endsWith(".") ? h.substring(0, h.length() - 1) : h;
    }

    private static String normalizeOrigin(String origin) {
        String o = origin.toLowerCase(Locale.ROOT);
        while (o.endsWith("/")) {
            o = o.substring(0, o.length() - 1);
        }
        try {
            URI u = URI.create(o);
            if (u.getScheme() != null && u.getHost() != null) {
                boolean defaultPort = u.getPort() == -1
                        || ("http".equals(u.getScheme()) && u.getPort() == 80)
                        || ("https".equals(u.getScheme()) && u.getPort() == 443);
                return u.getScheme() + "://" + u.getHost() + (defaultPort ? "" : ":" + u.getPort());
            }
        } catch (IllegalArgumentException ignored) {
            // fall through: an unparseable origin only ever matches itself
        }
        return o;
    }

    private static boolean constantTimeEquals(String a, String b) {
        if (a == null || b == null) {
            return false;
        }
        return MessageDigest.isEqual(a.getBytes(StandardCharsets.UTF_8), b.getBytes(StandardCharsets.UTF_8));
    }
}
