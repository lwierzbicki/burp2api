package com.burp2api.handlers;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.RETURNS_DEEP_STUBS;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import burp.api.montoya.MontoyaApi;
import com.burp2api.config.ApiConfig;
import com.burp2api.database.DatabaseService;
import com.burp2api.database.TrafficQueue;
import io.javalin.Javalin;
import io.javalin.http.HandlerType;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.regex.Pattern;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * Registers the real route table against a mocked Montoya API and checks
 * properties of the table as a whole, which per-route tests cannot see.
 */
class RouteTableTest {

    private record Route(HandlerType method, String path) {
    }

    @TempDir
    Path tempDir;

    private DatabaseService databaseService;
    private Javalin app;
    private final List<Route> routes = new ArrayList<>();
    private final HttpClient client = HttpClient.newHttpClient();

    @BeforeEach
    void registerRealRoutes() {
        ApiConfig config = mock(ApiConfig.class);
        when(config.getDatabasePath()).thenReturn(tempDir.resolve("burp2api.db").toString());
        when(config.getSessionTag()).thenReturn("");
        when(config.getMaxStoredContentChars()).thenReturn(10 * 1024 * 1024);
        when(config.getBindHost()).thenReturn("127.0.0.1");
        MontoyaApi api = mock(MontoyaApi.class, RETURNS_DEEP_STUBS);
        when(api.project().name()).thenReturn("route-table-test");
        databaseService = new DatabaseService(api, config);
        databaseService.initialize();

        RouteHandler routeHandler = new RouteHandler(api, databaseService, mock(TrafficQueue.class), config);
        app = Javalin.create(c -> {
            c.showJavalinBanner = false;
            c.jsonMapper(routeHandler.getJsonMapper());
            routeHandler.getAccessGuard().configure(c);
        });
        app.events(events -> events.handlerAdded(info -> routes.add(new Route(info.getHttpMethod(), info.getPath()))));
        routeHandler.registerRoutes(app);
        app.start("127.0.0.1", 0);
    }

    @AfterEach
    void tearDown() {
        if (app != null) {
            app.stop();
        }
        if (databaseService != null) {
            databaseService.shutdown();
        }
    }

    /** Javalin dispatches to the first registered match, so order is behavior. */
    @Test
    void noRouteIsShadowedByAnEarlierRoute() {
        List<Route> endpoints = routes.stream().filter(r -> r.method().isHttpMethod()).toList();
        assertThat(endpoints).hasSizeGreaterThan(80);

        List<String> shadowed = new ArrayList<>();
        for (int later = 0; later < endpoints.size(); later++) {
            Route candidate = endpoints.get(later);
            String concrete = candidate.path().replaceAll("\\{[^}]+}|<[^>]+>", "x");
            for (int earlier = 0; earlier < later; earlier++) {
                Route first = endpoints.get(earlier);
                if (first.method() == candidate.method() && toPattern(first.path()).matcher(concrete).matches()) {
                    shadowed.add(candidate.method() + " " + candidate.path() + " is shadowed by " + first.path());
                }
            }
        }
        assertThat(shadowed).isEmpty();
    }

    private static Pattern toPattern(String path) {
        StringBuilder regex = new StringBuilder();
        for (String segment : path.split("/", -1)) {
            if (segment.startsWith("{") && segment.endsWith("}")) {
                regex.append("/[^/]+");
            } else if (segment.startsWith("<") && segment.endsWith(">")) {
                regex.append("/.+");
            } else if (segment.equals("*")) {
                regex.append("/.*");
            } else if (!segment.isEmpty()) {
                regex.append("/").append(Pattern.quote(segment));
            }
        }
        return Pattern.compile(regex.length() == 0 ? "/" : regex.toString());
    }

    private HttpResponse<String> post(String path, String body) throws Exception {
        HttpRequest request = HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + app.port() + path))
                .header("Content-Type", "application/json")
                .POST(HttpRequest.BodyPublishers.ofString(body)).build();
        return client.send(request, HttpResponse.BodyHandlers.ofString());
    }

    /** A missing or malformed body is the caller's mistake: 400, never the catch-all 500. */
    @Test
    void missingOrMalformedJsonBodyIsABadRequest() throws Exception {
        for (String path : List.of("/proxy/send", "/proxy/replay", "/proxy/tag", "/proxy/comment",
                "/proxy/query/save", "/session/tag", "/session/cookies", "/bchecks", "/bchecks/validate",
                "/scanner/scan-request", "/scope/exclude", "/auth/cookies", "/config/validate")) {
            for (String body : List.of("", "{not json", "[1,2]", "null")) {
                HttpResponse<String> response = post(path, body);
                assertThat(response.statusCode()).as("POST %s with body '%s': %s", path, body, response.body())
                        .isEqualTo(400);
                assertThat(response.body()).contains("request body");
            }
        }
    }

    @Test
    void wellFormedBodyStillReachesRouteValidation() throws Exception {
        HttpResponse<String> response = post("/proxy/send", "{\"method\":\"GET\"}");

        assertThat(response.statusCode()).isEqualTo(400);
        assertThat(response.body()).contains("Missing required fields");
    }
}
