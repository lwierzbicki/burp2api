package com.burp2api.handlers;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import com.burp2api.services.BCheckService;
import io.javalin.Javalin;
import io.javalin.http.NotFoundResponse;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.util.Map;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

/**
 * A route that answers 404 for a missing resource (an unknown scan task, BCheck
 * or profile) must keep its own body: the generic "API endpoint not found"
 * payload is only for requests no route matched. Found in the 1.2.0 in-Burp
 * smoke test, where every such response read as a missing endpoint.
 */
class NotFoundHandlingTest {

    private Javalin app;
    private final HttpClient client = HttpClient.newHttpClient();

    @AfterEach
    void stop() {
        if (app != null) {
            app.stop();
        }
    }

    private HttpResponse<String> get(String path) throws Exception {
        HttpRequest request = HttpRequest.newBuilder(
                URI.create("http://127.0.0.1:" + app.port() + path)).GET().build();
        return client.send(request, HttpResponse.BodyHandlers.ofString());
    }

    private void startWithNotFoundHandler() {
        app = Javalin.create(c -> c.showJavalinBanner = false);
        app.before(ctx -> ctx.header("X-Before", "ran"));
        app.exception(NotFoundResponse.class, (e, ctx) -> RouteHandler.handleNotFound(ctx));
        app.get("/things/{id}", ctx -> ctx.status(404).json(Map.of(
                "error", "Thing not found",
                "thing_id", ctx.pathParam("id"))));
        app.start("127.0.0.1", 0);
    }

    @Test
    void routeOwn404BodyIsPreserved() throws Exception {
        startWithNotFoundHandler();

        HttpResponse<String> response = get("/things/42");

        assertThat(response.statusCode()).isEqualTo(404);
        assertThat(response.body()).contains("Thing not found").contains("\"thing_id\":\"42\"");
        assertThat(response.body()).doesNotContain("API endpoint not found");
    }

    @Test
    void unmatchedPathGetsGenericEndpointNotFound() throws Exception {
        startWithNotFoundHandler();

        HttpResponse<String> response = get("/no/such/route");

        assertThat(response.statusCode()).isEqualTo(404);
        assertThat(response.body()).contains("API endpoint not found").contains("\"path\":\"/no/such/route\"");
        assertThat(response.headers().firstValue("Content-Type").orElse("")).contains("application/json");
    }

    @Test
    void bcheckStaticRoutesAreNotShadowedByTheIdRoute() throws Exception {
        BCheckService service = mock(BCheckService.class);
        when(service.getBCheckStats()).thenReturn(Map.of("total_bchecks", 0));
        when(service.getBCheck("some-id")).thenReturn(Map.of("success", true, "id", "some-id"));
        app = Javalin.create(c -> c.showJavalinBanner = false);
        new BCheckRouteRegistrar(service).registerRoutes(app);
        app.start("127.0.0.1", 0);

        assertThat(get("/bchecks/stats").body()).contains("total_bchecks");
        assertThat(get("/bchecks/templates").statusCode()).isEqualTo(200);
        assertThat(get("/bchecks/security-rules").statusCode()).isEqualTo(200);
        assertThat(get("/bchecks/some-id").body()).contains("\"id\":\"some-id\"");
    }
}
