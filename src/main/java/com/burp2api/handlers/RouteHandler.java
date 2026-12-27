package com.burp2api.handlers;

import com.burp2api.utils.ErrorMessages;
import burp.api.montoya.MontoyaApi;
import burp.api.montoya.collaborator.CollaboratorPayload;
import burp.api.montoya.collaborator.Interaction;
import burp.api.montoya.collaborator.SecretKey;
import burp.api.montoya.collaborator.DnsDetails;
import burp.api.montoya.collaborator.HttpDetails;
import burp.api.montoya.collaborator.SmtpDetails;
import burp.api.montoya.http.message.responses.HttpResponse;

import com.burp2api.BurpApiExtension;
import com.burp2api.config.ApiConfig;
import com.burp2api.database.DatabaseService;
import com.burp2api.database.TrafficQueue;
import com.burp2api.database.schema.SchemaManager;
import com.burp2api.services.ScanTaskManager;
import com.burp2api.services.BCheckService;
import com.burp2api.services.ProxyInterceptionService;
import com.burp2api.handlers.SessionRouteRegistrar;
import com.burp2api.handlers.CollaboratorRouteRegistrar;
import com.burp2api.utils.CurlGenerator;
import com.burp2api.utils.BodyCodec;
import com.burp2api.utils.HeaderInput;
import com.burp2api.utils.HeaderList;
import com.burp2api.utils.StoredText;
import com.burp2api.handlers.BCheckRouteRegistrar;
import com.burp2api.websocket.WebSocketManager;
import com.burp2api.websocket.EventBroadcaster;
import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.datatype.jsr310.JavaTimeModule;
import io.javalin.Javalin;
import io.javalin.http.Context;
import io.javalin.http.NotFoundResponse;
import io.javalin.json.JsonMapper;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.lang.reflect.Type;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.time.Instant;
import java.util.*;
import java.util.concurrent.CompletableFuture;
import java.util.stream.Collectors;

/**
 * Handles all HTTP route registrations and request processing for the REST API.
 * This class acts as the main router and controller for all API endpoints.
 * 
 * @version 1.0.0
 */
public class RouteHandler {
    
    private static final Logger logger = LoggerFactory.getLogger(RouteHandler.class);
    
    final MontoyaApi api;
    final DatabaseService databaseService;
    private final TrafficQueue trafficQueue;
    final ApiConfig config;
    final ObjectMapper objectMapper;
    private final JsonMapper jsonMapper;
    private final ScanTaskManager scanTaskManager;
    com.burp2api.services.ProxyInterceptionService proxyInterceptionService;
    
    // BChecks service
    private final BCheckService bCheckService;
    
    //  WebSocket streaming components
    private final WebSocketManager webSocketManager;
    private final EventBroadcaster eventBroadcaster;
    
    // Curl generator for creating curl commands
    private final Object curlGenerator;

    // Per-session_tag cookie jar for stateful /proxy/send and /proxy/replay flows.
    final com.burp2api.utils.SessionCookieJar cookieJar = new com.burp2api.utils.SessionCookieJar();
    private final ApiAccessGuard accessGuard;
    
    /**
     * Constructor for RouteHandler.
     * 
     * @param api The MontoyaApi instance
     * @param databaseService The database service for data persistence
     * @param trafficQueue The traffic queue for asynchronous processing
     * @param config The API configuration
     */
    public RouteHandler(MontoyaApi api, DatabaseService databaseService, TrafficQueue trafficQueue, ApiConfig config) {
        this.api = api;
        this.databaseService = databaseService;
        this.trafficQueue = trafficQueue;
        this.config = config;
        this.objectMapper = new ObjectMapper();
        this.accessGuard = new ApiAccessGuard(config.getBindHost(), config.getAuthToken(),
                config.getAllowedHosts(), config.getAllowedOrigins());
        
        //  Initialize WebSocket components
        this.webSocketManager = new WebSocketManager();
        this.eventBroadcaster = new EventBroadcaster(this.webSocketManager);
        
        // Initialize ScanTaskManager
        this.scanTaskManager = new ScanTaskManager(databaseService, webSocketManager);
        
        // Initialize BCheck service
        this.bCheckService = new BCheckService(api, config, databaseService);
        
        // Initialize curl generator (placeholder - would need actual implementation)
        this.curlGenerator = null;
        
        // Create JsonMapper for Javalin
        this.jsonMapper = new JsonMapper() {
            @Override
            public String toJsonString(Object obj, Type type) {
                try {
                    return objectMapper.writeValueAsString(obj);
                } catch (Exception e) {
                    throw new RuntimeException("Failed to serialize object to JSON", e);
                }
            }
            
            @Override
            public <T> T fromJsonString(String json, Type targetType) {
                try {
                    return objectMapper.readValue(json, objectMapper.constructType(targetType));
                } catch (Exception e) {
                    throw new RuntimeException("Failed to deserialize JSON to object", e);
                }
            }
        };
    }
    
    /**
     * Checks if database service is available and returns appropriate error response if not.
     * 
     * @param ctx The Javalin context
     * @return true if database is available, false if not (and error response is set)
     */
    boolean checkDatabaseAvailable(io.javalin.http.Context ctx) {
        if (databaseService == null || !databaseService.isInitialized()) {
            ctx.status(503).json(Map.of(
                "error", "Database not available",
                "message", "Database service is not initialized. Please configure the extension in the 'REST API Config' tab.",
                "status", "service_unavailable"
            ));
            return false;
        }
        
        // REMOVED: Project change checking was causing database instability
        
        return true;
    }
    
    /**
     * Registers all API routes with the Javalin application.
     * 
     * @param app The Javalin application instance
     */
    /**
     * Answers a request that no route matched. Javalin raises
     * {@link NotFoundResponse} for those, so this is mapped as an exception
     * handler rather than a 404 error handler: an error handler also runs for the
     * 404 a route sets itself for a missing resource and would replace its body.
     */
    static void handleNotFound(Context ctx) {
        logger.warn("API endpoint not found: {} {}", ctx.method(), ctx.path());

        Map<String, Object> errorResponse = new HashMap<>();
        errorResponse.put("error", "Not found");
        errorResponse.put("message", "API endpoint not found");
        errorResponse.put("timestamp", System.currentTimeMillis());
        errorResponse.put("path", ctx.path());

        ctx.status(404).json(errorResponse);
    }

    public void registerRoutes(Javalin app) {
        logger.info("Registering API routes");

        // Access gate first, so nothing below runs for a refused request: Host allowlist
        // (DNS rebinding), browser-origin check (cross-site pages), optional bearer token.
        // The WebSocket upgrade is gated by the same guard via getAccessGuard().configure().
        accessGuard.install(app);
        // Specific mapper so guard refusals render as 401/403 instead of the generic 500 handler below.
        app.exception(io.javalin.http.HttpResponseException.class, (e, ctx) -> {
            ctx.status(e.getStatus()).json(Map.of(
                "error", ErrorMessages.forClient(e),
                "status", e.getStatus()
            ));
        });
        if (accessGuard.isAuthEnabled()) {
            logger.info("Bearer-token authentication ENABLED for all routes except /health");
        }
        if (!accessGuard.isHostCheckEnabled()) {
            logger.warn("API is bound to a wildcard address with no BURP2API_ALLOWED_HOSTS - Host header validation is OFF");
        }

        // Add request logging middleware
        app.before(ctx -> {
            logger.debug("API Request: {} {} from {}",
                       ctx.method(),
                       ctx.path(),
                       ctx.ip());
            
            // Log request body if present (for POST/PUT requests)
            if (!ctx.body().isEmpty()) {
                logger.debug("Request body: {}", ctx.body());
            }
            
            // Log query parameters if present
            if (!ctx.queryParamMap().isEmpty()) {
                logger.debug("Query parameters: {}", ctx.queryParamMap());
            }
        });
        
        // Add response logging middleware
        app.after(ctx -> {
            Long startTime = ctx.attribute("requestStartTime");
            long duration = startTime != null ? System.currentTimeMillis() - startTime : 0;
            logger.debug("API Response: {} {} -> {} ({}ms)",
                       ctx.method(),
                       ctx.path(),
                       ctx.status(),
                       duration);
        });
        
        // Add request timing
        app.before(ctx -> ctx.attribute("requestStartTime", System.currentTimeMillis()));
        
        // Add exception handling middleware
        app.exception(Exception.class, (exception, ctx) -> {
            logger.error("Unhandled exception in API endpoint {} {}: {}", 
                        ctx.method(), 
                        ctx.path(), 
                        exception.getMessage(), 
                        exception);
            
            Map<String, Object> errorResponse = new HashMap<>();
            errorResponse.put("error", "Internal server error");
            errorResponse.put("message", ErrorMessages.forClient(exception));
            errorResponse.put("timestamp", System.currentTimeMillis());
            errorResponse.put("path", ctx.path());
            
            ctx.status(500).json(errorResponse);
        });
        
        // Add 404 handler
        app.exception(NotFoundResponse.class, (e, ctx) -> handleNotFound(ctx));
        
        // Root endpoint
        app.get("/", ctx -> {
            Map<String, Object> response = new HashMap<>();
            response.put("name", BurpApiExtension.getName());
            response.put("version", BurpApiExtension.getVersion());
            response.put("status", "running");
            response.put("endpoints", getEndpointList());
            ctx.json(response);
        });
        
        // Version endpoint
        app.get("/version", ctx -> {
            Map<String, Object> response = new HashMap<>();
            response.put("api_version", BurpApiExtension.getVersion());
            // Build's target schema version — a capability signal decoupled from
            // any open database. Byte-exact raw capture (#24) requires >= 12, so
            // an operator can confirm their jar has the lossless-capture fix.
            response.put("schema_version", SchemaManager.currentSchemaVersion());

            // Convert Burp version to serializable format
            var burpVersion = api.burpSuite().version();
            Map<String, Object> burpVersionInfo = new HashMap<>();
            burpVersionInfo.put("name", burpVersion.name());
            burpVersionInfo.put("version_string", burpVersion.toString());
            burpVersionInfo.put("build_number", burpVersion.buildNumber());
            burpVersionInfo.put("edition", burpVersion.edition().toString());
            
            response.put("burp_version", burpVersionInfo);
            ctx.json(response);
        });
        
        // Health check endpoint
        app.get("/health", ctx -> {
            Map<String, Object> response = new HashMap<>();
            response.put("status", "healthy");
            response.put("database", databaseService != null && databaseService.isInitialized() ? "connected" : "disconnected");
            // #25: echo the bound port/host and version so an operator or agent
            // who reaches the service can confirm it and correct a stale, remembered
            // port. /health stays unauthenticated, so this is safe to expose.
            response.put("port", config.getPort());
            response.put("bind", config.getBindHost());
            response.put("version", BurpApiExtension.getVersion());
            response.put("timestamp", System.currentTimeMillis());
            ctx.json(response);
        });
        
        
        // Project information endpoint
        app.get("/project", ctx -> {
            Map<String, Object> response = new HashMap<>();
            
            if (databaseService != null && databaseService.isInitialized()) {
                response.put("current_project", databaseService.getCurrentProjectName());
                response.put("database_path", databaseService.getCurrentDatabasePath());
                response.put("database_status", "connected");
            } else {
                response.put("current_project", null);
                response.put("database_path", null);
                response.put("database_status", "disconnected");
            }
            
            response.put("timestamp", System.currentTimeMillis());
            ctx.json(response);
        });
        
        
        // Initialize ScanTaskManager
        try {
            scanTaskManager.initialize();
            logger.info("ScanTaskManager initialized successfully");
        } catch (Exception e) {
            logger.error("Failed to initialize ScanTaskManager", e);
        }
        
        // Register proxy routes
        new ProxyRouteRegistrar(this).registerProxyRoutes(app);
        
        // Register scope routes
        new ScopeRouteRegistrar(this).registerScopeRoutes(app);
        
        // Register scanner routes
        registerScannerRoutes(app);
        
        // Register BCheck routes 
        registerBCheckRoutes(app);
        
        // Register configuration management routes
        registerConfigurationRoutes(app);
        
        // Register authentication routes
        new AuthRouteRegistrar(this).registerAuthRoutes(app);
        
        // Register documentation routes 
        new DocumentationRouteRegistrar(this).registerDocumentationRoutes(app);
        
        // Register collaborator routes
        registerCollaboratorRoutes(app);

        // Register session management routes
        registerSessionRoutes(app);

        // Register traffic metadata routes
        TrafficMetadataRouteRegistrar metadataRegistrar = new TrafficMetadataRouteRegistrar(this);
        metadataRegistrar.registerTrafficMetadataRoutes(app);
        metadataRegistrar.registerCurlGeneratorRoutes(app);



        // Register replay functionality - using replay-matched format
        app.post("/proxy/replay", ctx -> {
            if (!checkDatabaseAvailable(ctx)) return;
            
            try {
                Map<String, Object> requestData = JsonBody.readObject(ctx);
                if (requestData == null) {
                    return;
                }
                
                // Extract request IDs. Each entry may be a bare id or an object
                // {id, expect:{method?,url?}} that asserts which request the id
                // must resolve to; a top-level `expect` applies to every bare id
                // (#28 opt-in cross-check against the silent-wrong-replay).
                List<Long> requestIds = new ArrayList<>();
                Map<Long, Map<String, String>> expectById = new HashMap<>();
                Map<String, String> topExpect = parseExpect(requestData.get("expect"));
                if (requestData.containsKey("request_ids")) {
                    List<Object> ids = (List<Object>) requestData.get("request_ids");
                    for (Object entry : ids) {
                        long id;
                        Map<String, String> expect = topExpect;
                        if (entry instanceof Map) {
                            Map<?, ?> obj = (Map<?, ?>) entry;
                            Object idVal = obj.get("id");
                            if (idVal == null) {
                                continue;
                            }
                            id = Long.valueOf(idVal.toString());
                            Map<String, String> perId = parseExpect(obj.get("expect"));
                            if (perId != null) {
                                expect = perId;
                            }
                        } else {
                            id = Long.valueOf(entry.toString());
                        }
                        requestIds.add(id);
                        if (expect != null) {
                            expectById.put(id, expect);
                        }
                    }
                } else {
                    ctx.status(400).json(Map.of(
                        "error", "Missing request_ids",
                        "message", "Must provide 'request_ids' array",
                        "example", Map.of("request_ids", List.of(1, 2, 3))
                    ));
                    return;
                }
                
                String sessionTag = (String) requestData.getOrDefault("session_tag",
                    config.getSessionTag() + "_replay_" + System.currentTimeMillis());

                // Session-scoped cookie jar mode, as on /proxy/send.
                String cookieJarMode = ((String) requestData.getOrDefault("cookie_jar", "off")).toLowerCase();
                boolean useCookieJar = "use".equals(cookieJarMode) || "reset".equals(cookieJarMode);
                if ("reset".equals(cookieJarMode)) {
                    cookieJar.reset(sessionTag);
                }

                List<Map<String, Object>> results = new ArrayList<>();
                List<Map<String, Object>> errors = new ArrayList<>();
                List<Long> notFound = new ArrayList<>();
                List<Map<String, Object>> mismatched = new ArrayList<>();

                // Get records to replay. Unknown ids are reported (not silently
                // dropped), and an id that resolves to a request other than the
                // one the caller asserted via `expect` is refused (#28).
                List<Map<String, Object>> recordsToReplay = new ArrayList<>();
                for (Long id : requestIds) {
                    Map<String, Object> record = databaseService.getTrafficById(id);
                    if (record == null) {
                        notFound.add(id);
                        continue;
                    }
                    Map<String, String> expect = expectById.get(id);
                    if (expect != null) {
                        String actualMethod = (String) record.get("method");
                        String actualUrl = (String) record.get("url");
                        boolean methodOk = expect.get("method") == null
                            || expect.get("method").equalsIgnoreCase(actualMethod);
                        boolean urlOk = expect.get("url") == null
                            || expect.get("url").equals(actualUrl);
                        if (!methodOk || !urlOk) {
                            Map<String, Object> actual = new HashMap<>();
                            actual.put("method", actualMethod);
                            actual.put("url", actualUrl);
                            Map<String, Object> mm = new HashMap<>();
                            mm.put("id", id);
                            mm.put("expected", expect);
                            mm.put("actual", actual);
                            mismatched.add(mm);
                            continue;
                        }
                    }
                    recordsToReplay.add(record);
                }

                if (recordsToReplay.isEmpty()) {
                    // Separate an explicit expectation mismatch (409) from ids
                    // that simply do not resolve (404).
                    if (!mismatched.isEmpty()) {
                        ctx.status(409).json(Map.of(
                            "error", "Replay id did not match the expected request",
                            "message", "No id both resolved and matched its expected "
                                + "method/url; nothing was replayed. See issue #28.",
                            "mismatched", mismatched,
                            "not_found", notFound
                        ));
                        return;
                    }
                    ctx.status(404).json(Map.of(
                        "error", "No records found",
                        "message", "No traffic records found for the specified IDs",
                        "not_found", notFound
                    ));
                    return;
                }
                
                // Replay each record
                for (Map<String, Object> record : recordsToReplay) {
                    try {
                        String method = (String) record.get("method");
                        String url = (String) record.get("url");
                        String headers = (String) record.get("headers");
                        String body = (String) record.get("body");
                        Long originalId = (Long) record.get("id");
                        
                        // Create HTTP request exactly like replay-matched
                        burp.api.montoya.http.message.requests.HttpRequest httpRequest = 
                            burp.api.montoya.http.message.requests.HttpRequest.httpRequestFromUrl(url)
                                .withMethod(method)
                                .withBody(body != null ? body : "");
                        
                        // Check API availability exactly like replay-matched
                        if (api == null) {
                            logger.error("Burp API is not available for replay. Skipping request.");
                            continue; // Skip this request and continue with next one
                        }
                        
                        var httpService = api.http();
                        if (httpService == null) {
                            logger.error("Burp HTTP service is not available for replay. Skipping request.");
                            continue; // Skip this request and continue with next one
                        }

                        // Apply the session cookie jar to the replayed request.
                        if (useCookieJar) {
                            httpRequest = applyCookieJar(httpRequest, sessionTag, url,
                                (String) record.get("host"));
                        }

                        // Send request exactly like replay-matched
                        burp.api.montoya.http.message.HttpRequestResponse response =
                            httpService.sendRequest(httpRequest);

                        // Ingest Set-Cookie so subsequent replays under this tag
                        // carry the (possibly rotated) cookies.
                        if (useCookieJar && response.response() != null) {
                            cookieJar.update(sessionTag, (String) record.get("host"),
                                response.response().headers().toString());
                        }

                        // Store the replayed request and response exactly like replay-matched
                        long replayId = databaseService.storeRawTraffic(
                            method, url, (String) record.get("host"), headers, body,
                            response.response().headers().toString(), response.response().bodyToString(),
                            (int) response.response().statusCode(), sessionTag
                        );
                        
                        // Record lineage so /proxy/replay/lineage/{id} can list this replay.
                        // A deduplicated store can hand back the original row itself.
                        if (replayId > 0 && originalId != null && originalId != replayId) {
                            databaseService.setReplayLineage(replayId, originalId);
                        }

                        Map<String, Object> result = new HashMap<>();
                        result.put("original_id", originalId);
                        result.put("replay_id", replayId);
                        result.put("method", method);
                        result.put("url", url);
                        result.put("status_code", response.response().statusCode());
                        result.put("response_length", response.response().body().length());
                        
                        results.add(result);
                        
                    } catch (Exception e) {
                        Map<String, Object> error = new HashMap<>();
                        error.put("original_id", record.get("id"));
                        error.put("url", record.get("url"));
                        error.put("error", ErrorMessages.forClient(e));
                        errors.add(error);
                    }
                }
                
                // Count actual successes vs failures (like replay-matched does)
                long successCount = results.stream()
                    .mapToLong(r -> {
                        Object replayId = r.get("replay_id");
                        // Positive replay_id = success, -2 or negative = failure
                        return (replayId instanceof Number && ((Number) replayId).longValue() > 0) ? 1 : 0;
                    }).sum();
                
                long failureCount = results.size() - successCount + errors.size();
                
                // Build response
                Map<String, Object> response = new HashMap<>();
                response.put("successful_replays", successCount);
                response.put("failed_replays", failureCount);
                response.put("total_requests", requestIds.size());
                response.put("replay_results", results);
                response.put("session_tag", sessionTag);
                response.put("timestamp", System.currentTimeMillis());
                
                if (!errors.isEmpty()) {
                    response.put("errors", errors);
                }
                if (!notFound.isEmpty()) {
                    response.put("not_found", notFound);
                }
                if (!mismatched.isEmpty()) {
                    response.put("mismatched", mismatched);
                }

                ctx.json(response);

            } catch (Exception e) {
                logger.error("Replay endpoint error: {}", e.getMessage());
                ctx.status(500).json(Map.of(
                    "error", "Failed to process replay request",
                    "message", ErrorMessages.forClient(e)
                ));
            }
        });
        
        // Save query preset
        app.post("/proxy/query/save", ctx -> {
            if (!checkDatabaseAvailable(ctx)) return;
            
            try {
                Map<String, Object> requestData = JsonBody.readObject(ctx);
                if (requestData == null) {
                    return;
                }
                String name = (String) requestData.get("name");
                Map<String, Object> queryParams = (Map<String, Object>) requestData.get("query_params");
                String description = (String) requestData.get("description");
                
                if (name == null || name.trim().isEmpty()) {
                    ctx.status(400).json(Map.of(
                        "error", "Missing name parameter",
                        "message", "name parameter is required"
                    ));
                    return;
                }
                
                if (queryParams == null) {
                    ctx.status(400).json(Map.of(
                        "error", "Missing query_params parameter", 
                        "message", "query_params parameter is required"
                    ));
                    return;
                }
                
                // Get current session tag
                String sessionTag = ctx.sessionAttribute("session_tag");
                if (sessionTag == null) {
                    sessionTag = "default";
                }
                
                String queryParamsJson = objectMapper.writeValueAsString(queryParams);
                
                // Note: DatabaseService already handles uniqueness for test queries
                long queryId = databaseService.saveQuery(name, description, queryParamsJson, sessionTag);
                
                if (queryId > 0) {
                    ctx.json(Map.of(
                        "success", true,
                        "query_id", queryId,
                        "name", name,
                        "message", "Query saved successfully"
                    ));
                } else {
                    ctx.status(500).json(Map.of(
                        "error", "Failed to save query",
                        "message", "Query could not be saved (may already exist)"
                    ));
                }
                
            } catch (Exception e) {
                logger.error("Failed to save query", e);
                ctx.status(500).json(Map.of(
                    "error", "Failed to save query",
                    "message", ErrorMessages.forClient(e)
                ));
            }
        });
        
        // List saved queries
        app.get("/proxy/query/list", ctx -> {
            if (!checkDatabaseAvailable(ctx)) return;
            
            try {
                String sessionTag = ctx.queryParam("session_tag");
                List<Map<String, Object>> queries = databaseService.listSavedQueries(sessionTag);
                
                // Parse query_params JSON for each query
                for (Map<String, Object> query : queries) {
                    String queryParamsJson = (String) query.get("query_params");
                    if (queryParamsJson != null) {
                        try {
                            @SuppressWarnings("unchecked")
                            Map<String, Object> queryParams = objectMapper.readValue(queryParamsJson, Map.class);
                            query.put("query_params", queryParams);
                        } catch (Exception e) {
                            logger.warn("Failed to parse query_params for query {}: {}", query.get("name"), e.getMessage());
                        }
                    }
                }
                
                Map<String, Object> response = new HashMap<>();
                response.put("queries", queries);
                response.put("count", queries.size());
                response.put("session_tag_filter", sessionTag);
                
                ctx.json(response);
                
            } catch (Exception e) {
                logger.error("Failed to list saved queries", e);
                ctx.status(500).json(Map.of(
                    "error", "Failed to list queries",
                    "message", ErrorMessages.forClient(e)
                ));
            }
        });
        
        // Load saved query - WITH DATABASE
        app.get("/proxy/query/load", ctx -> {
            String name = ctx.queryParam("name");
            if (name == null) {
                ctx.status(400).json(Map.of("error", "Missing name"));
                return;
            }
            
            try {
                Map<String, Object> query = databaseService.loadQuery(name);
                if (query != null) {
                    ctx.json(query);
                } else {
                    ctx.status(404).json(Map.of("error", "Query not found"));
                }
            } catch (Exception e) {
                ctx.status(500).json(Map.of("error", "Database error", "message", ErrorMessages.forClient(e)));
            }
        });
        
        // Delete saved query - WITH DATABASE
        app.delete("/proxy/query/{name}", ctx -> {
            String name = ctx.pathParam("name");
            try {
                boolean success = databaseService.deleteSavedQuery(name);
                if (success) {
                    ctx.json(Map.of("success", true, "name", name, "message", "Query deleted successfully"));
                } else {
                    ctx.status(404).json(Map.of("error", "Query not found"));
                }
            } catch (Exception e) {
                ctx.status(500).json(Map.of("error", "Database error", "message", ErrorMessages.forClient(e)));
            }
        });
        
        // WebSocket endpoints
        app.get("/ws/stats", ctx -> {
            try {
                logger.info("WebSocket stats endpoint called");
                Map<String, Object> stats = webSocketManager.getConnectionStats();
                logger.info("WebSocket stats retrieved successfully: {}", stats);
                
                // Create a completely safe response using primitive types only
                Map<String, Object> safeResponse = new HashMap<>();
                safeResponse.put("total_connections", 0);
                safeResponse.put("active_connections", 0);
                safeResponse.put("status", "healthy");
                safeResponse.put("timestamp", System.currentTimeMillis());
                
                // Try to get actual values safely
                if (stats != null) {
                    try {
                        Object totalConn = stats.get("total_connections");
                        if (totalConn instanceof Number) {
                            safeResponse.put("total_connections", ((Number) totalConn).intValue());
                        }
                        
                        Object activeConn = stats.get("active_connections");
                        if (activeConn instanceof Number) {
                            safeResponse.put("active_connections", ((Number) activeConn).longValue());
                        }
                        
                        Object lastActivity = stats.get("last_activity");
                        if (lastActivity instanceof Number) {
                            safeResponse.put("last_activity", ((Number) lastActivity).longValue());
                        }
                        
                        Object totalEvents = stats.get("total_events_sent");
                        if (totalEvents instanceof Number) {
                            safeResponse.put("total_events_sent", ((Number) totalEvents).longValue());
                        }
                        
                        Object uptime = stats.get("uptime_ms");
                        if (uptime instanceof Number) {
                            safeResponse.put("uptime_ms", ((Number) uptime).longValue());
                        }
                        
                        // Skip connections_by_session for now to avoid complex object serialization
                        safeResponse.put("connections_by_session", new HashMap<String, Integer>());
                    } catch (Exception statsError) {
                        logger.warn("Error extracting individual stats: {}", statsError.getMessage());
                    }
                }
                
                ctx.json(safeResponse);
                logger.info("WebSocket stats endpoint completed successfully");
            } catch (Exception e) {
                logger.error("Failed to get WebSocket stats", e);
                ctx.status(500).json(Map.of(
                    "error", "Failed to get WebSocket stats",
                    "message", ErrorMessages.forClient(e) != null ? ErrorMessages.forClient(e) : "Unknown error"
                ));
            }
        });
        
        app.get("/ws/test", ctx -> {
            try {
                String sessionTag = ctx.queryParam("session_tag");
                if (sessionTag == null) {
                    sessionTag = "test_broadcast";
                }
                
                // Broadcast a test message
                Map<String, Object> testData = Map.of(
                    "message", "WebSocket test broadcast", 
                    "timestamp", System.currentTimeMillis(),
                    "test", true
                );
                
                webSocketManager.broadcastToSession(
                    new com.burp2api.websocket.WebSocketEvent(
                        com.burp2api.websocket.WebSocketEventType.SYSTEM_STATUS, 
                        sessionTag,
                        testData
                    ), 
                    sessionTag
                );
                
                ctx.json(Map.of(
                    "success", true,
                    "message", "Test broadcast sent to WebSocket clients",
                    "session_tag", sessionTag,
                    "timestamp", System.currentTimeMillis()
                ));
                
                logger.info("WebSocket test broadcast sent for session: {}", sessionTag);
                
            } catch (Exception e) {
                logger.error("Failed to send WebSocket test broadcast", e);
                ctx.status(500).json(Map.of(
                    "error", "Failed to send test broadcast",
                    "message", ErrorMessages.forClient(e)
                ));
            }
        });
        
        // WebSocket streaming endpoint
        app.ws("/ws/stream", ws -> {
            ws.onConnect(ctx -> {
                webSocketManager.handleConnect(ctx);
            });
            
            ws.onMessage(ctx -> {
                webSocketManager.handleMessage(ctx, ctx.message());
            });
            
            ws.onClose(ctx -> {
                webSocketManager.handleDisconnect(ctx);
            });
            
            ws.onError(ctx -> {
                logger.error("WebSocket error for connection {}: {}", 
                    ctx.getSessionId(), ctx.error() != null ? ctx.error().getMessage() : "Unknown error");
            });
        });
        
        logger.info("All API routes registered successfully");
    }
    
    
    /**
     * Registers scanner-related routes.
     */
    private void registerScannerRoutes(Javalin app) {
        // Delegate to ScannerRouteRegistrar
        ScannerRouteRegistrar scannerRegistrar = new ScannerRouteRegistrar(api, databaseService, config, this, scanTaskManager);
        scannerRegistrar.registerRoutes(app);
    }
    
    /**
     * Registers BCheck-related routes .
     */
    private void registerBCheckRoutes(Javalin app) {
        // Delegate to BCheckRouteRegistrar
        BCheckRouteRegistrar bcheckRegistrar = new BCheckRouteRegistrar(bCheckService);
        bcheckRegistrar.registerRoutes(app);
    }
    
    /**
     * Registers configuration management routes.
     */
    private void registerConfigurationRoutes(Javalin app) {
        // Delegate to ConfigurationRouteRegistrar
        com.burp2api.handlers.ConfigurationRouteRegistrar configRegistrar = new com.burp2api.handlers.ConfigurationRouteRegistrar(databaseService, config);
        configRegistrar.registerRoutes(app);
    }
    
    /**
     * Reconstructs and returns the live session cookies for a host from captured
     * proxy traffic, so an agent can reuse an existing authenticated session
     * without re-running the interactive login flow.
     */
    /** Reconstructed cookies for a host plus how many exchanges were examined. */
    record ReconstructedCookies(com.burp2api.utils.CookieReconstructor.Result result,
                                        int exchangesExamined) {
    }

    /**
     * Reconstructs the live session cookies for {@code host} from captured proxy
     * traffic. Shared by the {@code /auth/cookies?host=} view and jar seeding.
     */
    ReconstructedCookies reconstructCookiesForHost(String host) {
        Map<String, String> searchParams = new HashMap<>();
        searchParams.put("host", host);
        searchParams.put("sort", "timestamp");
        searchParams.put("order", "desc");
        searchParams.put("limit", "500");

        List<Map<String, Object>> records = databaseService.searchTraffic(searchParams);

        // searchTraffic matches host as a substring; keep only exact host matches
        // (case-insensitive) so cookies are not leaked across unrelated hosts.
        List<com.burp2api.utils.CookieReconstructor.Exchange> exchanges = new ArrayList<>();
        for (Map<String, Object> record : records) {
            String recordHost = (String) record.get("host");
            if (recordHost == null || !recordHost.equalsIgnoreCase(host)) {
                continue;
            }
            exchanges.add(new com.burp2api.utils.CookieReconstructor.Exchange(
                (String) record.get("headers"),
                (String) record.get("response_headers")
            ));
        }

        com.burp2api.utils.CookieReconstructor.Result result =
            com.burp2api.utils.CookieReconstructor.reconstruct(host, exchanges);
        return new ReconstructedCookies(result, exchanges.size());
    }

    
    /**
     * Gets the list of available endpoints.
     * 
     * @return List of endpoint descriptions
     */
    List<Map<String, String>> getEndpointList() {
        return List.of(
            // Core endpoints
            Map.of("method", "GET", "path", "/", "description", "API information"),
            Map.of("method", "GET", "path", "/version", "description", "Version information"),
            Map.of("method", "GET", "path", "/health", "description", "Health check"),
            Map.of("method", "GET", "path", "/project", "description", "Current project information and database status"),
            
            // Proxy traffic management
            Map.of("method", "GET", "path", "/proxy/search", "description", "Search captured traffic (this store only; run POST /proxy/import-history first for pre-existing browser history). Filters: url, match, method, host, hosts[], status_code, session_tag, tags, has_tags, has_comments, comment, case_insensitive, start_time, end_time, since, limit, offset. The 'url' filter is a substring match by default; use match=exact to pin one full URL exactly, or wildcards (* and ?) in 'url'. To locate one specific captured request reliably, tag it (POST /proxy/tag or the send/replay session_tag) and filter by session_tag. Returns an object with a 'results' array, count, total_count, filters, and 'pagination' only when limit/offset is set."),
            Map.of("method", "GET", "path", "/proxy/search/download", "description", "Download search results as JSON or CSV (format=json|csv). Exports every matching row; limit/offset are ignored. Optional max_rows caps the export; X-Export-Rows and X-Export-Truncated report the outcome"),
            Map.of("method", "GET", "path", "/proxy/search/metadata", "description", "Search tagged and commented records with metadata filters (tags, has_tags, has_comments, comment, session_tag, limit)"),
            Map.of("method", "GET", "path", "/proxy/history", "description", "Get proxy history with optimized scope filtering and performance enhancements (limit, offset, isInScope, notInScope)"),
            Map.of("method", "POST", "path", "/proxy/send", "description", "Send HTTP request and capture response (requires: method, url; optional: headers as newline-separated 'Name: Value' lines, body, session_tag, cookie_jar=use|reset|off for a session_tag-scoped cookie jar, follow_redirects, max_redirects)"),
            Map.of("method", "POST", "path", "/proxy/upload", "description", "Upload HAR files or raw HTTP logs for storage (supports JSON HAR format and plain text HTTP logs)"),
            Map.of("method", "POST", "path", "/proxy/import-history", "description", "Import the current Burp project's existing proxy history into this store (optional: session_tag). Prerequisite for searching pre-existing browser traffic via GET /proxy/search."),
            Map.of("method", "DELETE", "path", "/proxy/delete", "description", "Delete traffic records (options: all=true, session_tag=value, start_time/end_time)"),
            Map.of("method", "POST", "path", "/proxy/replay-matched", "description", "Replay traffic from search results or specific record IDs (requires: search_params or record_ids)"),
            Map.of("method", "GET", "path", "/proxy/stats", "description", "Get traffic statistics grouped by host, method, status code, and session tag. Supports host_limit (custom limit), all_hosts=true (remove limit), hosts[] (batch filtering), since (incremental updates)."),
            Map.of("method", "GET", "path", "/proxy/timeline", "description", "Get traffic timeline grouped by time intervals (interval=minute|hour|day; supports all search filters)"),
            Map.of("method", "GET", "path", "/proxy/har-export", "description", "Export proxy history as HAR file (supports all search filters; limit defaults to 1000)"),
            Map.of("method", "GET", "path", "/proxy/hosts", "description", "List every host present in captured traffic with its request count (accepts the /proxy/search filters; the host limit is lifted for this endpoint)"),

            //  Enhanced Proxy Features
            Map.of("method", "POST", "path", "/proxy/tag", "description", "Tag traffic records with analyst labels (requires: request_id, tags)"),
            Map.of("method", "POST", "path", "/proxy/comment", "description", "Add comments to traffic records (requires: request_id, comment)"),
            Map.of("method", "GET", "path", "/proxy/tags", "description", "Get all tagged traffic records (optional: session_tag filter)"),
            Map.of("method", "GET", "path", "/proxy/comments", "description", "Get all commented traffic records (optional: session_tag filter)"),
            Map.of("method", "POST", "path", "/proxy/replay", "description", "Replay requests by ID with header/body overrides and lineage tracking (requires: request_ids)"),
            Map.of("method", "GET", "path", "/proxy/replay/lineage/{id}", "description", "Track replay genealogy for forensic analysis (requires: id path parameter)"),
            Map.of("method", "GET", "path", "/proxy/search/request-body", "description", "FTS5-powered full-text search in request bodies (requires: q query parameter)"),
            Map.of("method", "GET", "path", "/proxy/search/response-body", "description", "FTS5-powered full-text search in response bodies (requires: q query parameter)"),
            Map.of("method", "POST", "path", "/proxy/query/save", "description", "Save query presets with JSON parameters (requires: name, query_params)"),
            Map.of("method", "GET", "path", "/proxy/query/load", "description", "Load saved query by name (requires: name parameter)"),
            Map.of("method", "GET", "path", "/proxy/query/list", "description", "List all saved queries with optional session filtering (optional: session_tag)"),
            Map.of("method", "DELETE", "path", "/proxy/query/{name}", "description", "Delete saved query by name (requires: name path parameter)"),
            
            //  Curl Generator
            Map.of("method", "GET", "path", "/proxy/request/{id}/curl", "description", "Generate a curl command for a captured request (requires: id; optional: redact, pretty, shell, metadata). The id is the public proxy_traffic.id from /proxy/search; an internal traffic_meta id (traffic_meta_id) is also accepted and resolved through its proxy_traffic_id link. Response echoes request_id (public id used), requested_id, and resolved_via ('id' or 'traffic_meta_id'); a miss returns a 404 naming the id space, not a bare Not found."),

            //  Byte-exact raw capture (#24)
            Map.of("method", "GET", "path", "/proxy/history/{id}/raw", "description", "Byte-exact raw request/response bytes for a stored row, base64-encoded (request_raw_b64/response_raw_b64 with present/omitted flags and max_raw_bytes)"),
            
            // Advanced Response Analysis (Montoya API 2025.8+)
            Map.of("method", "POST", "path", "/proxy/analyze/compare", "description", "Advanced response variation analysis using Montoya API ResponseVariationsAnalyzer (requires: request_ids array with 2+ IDs)"),
            Map.of("method", "POST", "path", "/proxy/analyze/keywords", "description", "Keyword-based security analysis using Montoya API ResponseKeywordsAnalyzer (requires: request_ids, keywords; optional: case_sensitive)"),
            
            // Real-time Proxy Interception (Montoya API 2025.8+)
            Map.of("method", "POST", "path", "/proxy/intercept/rules", "description", "Create real-time proxy interception rules for dynamic request/response modification (requires: name, type, condition, action)"),
            Map.of("method", "GET", "path", "/proxy/intercept/rules", "description", "List all active proxy interception rules with hit counts and status"),
            Map.of("method", "POST", "path", "/proxy/intercept/rules/{ruleId}/toggle", "description", "Enable or disable specific proxy interception rule (requires: enabled boolean)"),
            Map.of("method", "POST", "path", "/proxy/intercept/rules/{ruleId}/delete", "description", "Delete specific proxy interception rule by ID"),
            
            //  WebSocket Streaming
            Map.of("method", "WS", "path", "/ws/stream", "description", "Real-time WebSocket traffic streaming (query: session_tag; events: traffic.new, traffic.tagged, stats.updated, etc.)"),
            Map.of("method", "GET", "path", "/ws/stats", "description", "WebSocket connection statistics and performance metrics"),
            Map.of("method", "GET", "path", "/ws/test", "description", "Test WebSocket broadcasting functionality (optional: session_tag parameter)"),
            
            // Scope management (optimized)
            Map.of("method", "GET", "path", "/scope/current", "description", "Get current scope information with enhanced project configuration access"),
            Map.of("method", "GET", "path", "/scope/project-config", "description", "Export full project configuration or specific sections (optional: sections=target.scope,project_options.connections)"),
            Map.of("method", "POST", "path", "/scope/project-config", "description", "Import project options (e.g. a resource-pool template to throttle scans on low memory)"),
            Map.of("method", "GET", "path", "/config/user-config", "description", "Export user options or specific sections (optional: sections=user_options.rest_api) - e.g. capture the keyless REST API block"),
            Map.of("method", "POST", "path", "/config/user-config", "description", "Import user options (e.g. the keyless rest_api service block) into the running Burp instance"),
            Map.of("method", "GET", "path", "/scope/check", "description", "Check if URL is in scope (optimized with caching) (requires: url parameter)"),
            Map.of("method", "POST", "path", "/scope/exclude", "description", "Exclude URLs from scope (requires: url or urls; supports single URL or array)"),
            Map.of("method", "POST", "path", "/scope/import", "description", "Import URLs to scope (supports JSON array or plain text; options: type=include|exclude, session_tag)"),
            Map.of("method", "POST", "path", "/scope/reset", "description", "Reset scope by clearing all include/exclude rules (reads current rules from project config and uses Montoya API to clear them)"),
            
            // Scanner integration
            Map.of("method", "GET", "path", "/scanner/issues", "description", "Get scanner issues with filtering (severity, confidence, name, host, url, case_insensitive, limit, offset)"),
            Map.of("method", "GET", "path", "/scanner/queue", "description", "Get scanner queue status (limited by Burp API - shows available operations)"),
            Map.of("method", "POST", "path", "/scanner/scan-request", "description", "Scan raw HTTP request (requires: method, url; optional: headers, body, audit_config, session_tag)"),
            Map.of("method", "POST", "path", "/scanner/scan-url-list", "description", "Scan multiple URLs (requires: urls or url; optional: method, audit_config, session_tag)"),
            Map.of("method", "POST", "path", "/scanner/crawl", "description", "Start a crawl from seed URLs (requires: urls array or single url; optional: session_tag and crawl configuration fields)"),

            // Scan task tracking
            Map.of("method", "GET", "path", "/scanner/tasks", "description", "List scan tasks (optional: status, task_type, session_tag, limit defaults to 50, offset)"),
            Map.of("method", "GET", "path", "/scanner/tasks/{id}", "description", "Get one scan task's status and progress (requires: id path parameter; 'rest_'-prefixed ids are proxied to Burp's own scan_status/scan_metrics)"),
            Map.of("method", "DELETE", "path", "/scanner/tasks/{id}", "description", "Cancel a running scan task (requires: id path parameter)"),

            // Enhanced scanner (structured ScanRequest model)
            Map.of("method", "POST", "path", "/scanner/enhanced-scan", "description", "Start a scan from a structured ScanRequest body (url or urls, scan_type, audit_config, scan_optimization, crawl_configuration, authentication, scope_restrictions, custom_headers, session_tag)"),
            Map.of("method", "POST", "path", "/scanner/enhanced-scan/validate", "description", "Validate a ScanRequest body without starting it; returns valid, estimated_targets, and estimated_duration_minutes"),
            Map.of("method", "GET", "path", "/scanner/enhanced-scan/configurations", "description", "List the audit configurations, scan types, optimization strategies, insertion point types, and authentication types accepted by /scanner/enhanced-scan"),
            Map.of("method", "GET", "path", "/scanner/enhanced-scan/presets", "description", "List ready-made enhanced-scan presets (quick, thorough, discovery)"),

            // BCheck management
            Map.of("method", "GET", "path", "/bchecks", "description", "List imported BChecks"),
            Map.of("method", "POST", "path", "/bchecks", "description", "Import a BCheck from an inline script (requires: script; optional: name, description, enabled)"),
            Map.of("method", "POST", "path", "/bchecks/import-file", "description", "Import a BCheck from a .bcheck file on the Burp host (requires: file_path; optional: name, description, enabled)"),
            Map.of("method", "GET", "path", "/bchecks/{bcheckId}", "description", "Get one BCheck's details (requires: bcheckId path parameter)"),
            Map.of("method", "DELETE", "path", "/bchecks/{bcheckId}", "description", "Delete a BCheck (requires: bcheckId path parameter)"),
            Map.of("method", "POST", "path", "/bchecks/validate", "description", "Security-validate a BCheck script without importing it (requires: script)"),
            Map.of("method", "GET", "path", "/bchecks/stats", "description", "BCheck counts and status summary"),
            Map.of("method", "GET", "path", "/bchecks/templates", "description", "Starter BCheck script templates"),
            Map.of("method", "GET", "path", "/bchecks/security-rules", "description", "The rules POST /bchecks/validate enforces against a script"),

            // Authentication utilities
            Map.of("method", "GET", "path", "/auth/cookies", "description", "Get current cookies from Burp Cookie Jar"),
            Map.of("method", "POST", "path", "/auth/cookies", "description", "Add/inject cookies into Burp Cookie Jar"),
            Map.of("method", "POST", "path", "/auth/tokens", "description", "Configure token injection headers"),
            Map.of("method", "GET", "path", "/auth/tokens", "description", "Get token configurations"),
            
            
            // Session management (new)
            Map.of("method", "GET", "path", "/session/current", "description", "Get current session tag with statistics and usage information"),
            Map.of("method", "POST", "path", "/session/tag", "description", "Update session tag with auto-generation support (auto-generates if empty)"),
            Map.of("method", "POST", "path", "/session/new", "description", "Generate a new session tag and apply it (optional: prefix parameter)"),
            Map.of("method", "GET", "path", "/session/history", "description", "Get complete session history and statistics"),
            Map.of("method", "GET", "path", "/session/help", "description", "Complete documentation for session management API"),
            Map.of("method", "GET", "path", "/session/cookies", "description", "Inspect the session-scoped cookie jar for a session_tag (optional: session_tag)"),
            Map.of("method", "DELETE", "path", "/session/cookies", "description", "Reset (clear) the session-scoped cookie jar for a session_tag (optional: session_tag)"),
            Map.of("method", "POST", "path", "/session/cookies", "description", "Seed the session cookie jar from captured proxy traffic (requires: seed_host; optional: session_tag)"),
            
            // Collaborator integration (consolidated)
            Map.of("method", "GET", "path", "/collaborator/status", "description", "Check Collaborator connectivity and server status"),
            Map.of("method", "GET", "path", "/collaborator/interactions", "description", "Retrieve Collaborator interactions for a specific client (requires: client_secret; optional: payload, interaction_id, session_tag filters)"),
            Map.of("method", "POST", "path", "/collaborator/payloads", "description", "Generate payloads using default generator (shows in Collaborator tab; optional: count, options, custom_data, session_tag)"),
            Map.of("method", "POST", "path", "/collaborator/payloads/url", "description", "Generate single URL as plain text (like 'copy to clipboard' functionality)"),
            Map.of("method", "POST", "path", "/collaborator/payloads/client", "description", "Create pollable client with payloads (returns client_secret for API polling; optional: count, options, custom_data, session_tag)"),
            Map.of("method", "GET", "path", "/collaborator/discover-secrets", "description", "Create multiple collaborator clients and extract their secret keys for global access (optional: count parameter, max 20)"),
            Map.of("method", "GET", "path", "/collaborator/global-interactions", "description", "Query interactions across multiple secret keys without needing individual client access (requires: secret_keys parameter as comma-separated list)"),

            // Extension configuration (burp2api's own settings, not Burp's)
            Map.of("method", "GET", "path", "/config", "description", "Get burp2api's current runtime configuration"),
            Map.of("method", "PUT", "path", "/config", "description", "Update burp2api's runtime configuration (requires: configuration object)"),
            Map.of("method", "POST", "path", "/config/validate", "description", "Validate a configuration object without applying it"),
            Map.of("method", "POST", "path", "/config/reload", "description", "Reload configuration from disk"),
            Map.of("method", "GET", "path", "/config/environment", "description", "Show the BURP2API_* environment variables in effect"),
            Map.of("method", "GET", "path", "/config/profiles", "description", "List configuration profiles (held in memory only; not persisted across extension reloads)"),
            Map.of("method", "GET", "path", "/config/profiles/{profile}", "description", "Get one configuration profile (requires: profile path parameter)"),
            Map.of("method", "PUT", "path", "/config/profiles/{profile}", "description", "Create or overwrite a configuration profile (requires: profile path parameter and a configuration body)"),
            Map.of("method", "DELETE", "path", "/config/profiles/{profile}", "description", "Delete a configuration profile (requires: profile path parameter)"),
            Map.of("method", "GET", "path", "/config/databases", "description", "List the per-project SQLite databases in the active database directory (beside the .burp file, or ~/.burp2api/ for temporary projects) with size and last-modified time, and flag which one is active"),
            Map.of("method", "DELETE", "path", "/config/databases/{name}", "description", "Delete a project's SQLite database file by filename (must end in .db; deleting the active database is refused)"),

            // Documentation
            Map.of("method", "GET", "path", "/openapi", "description", "OpenAPI 3.0 specification"),
            Map.of("method", "GET", "path", "/docs", "description", "Swagger UI documentation interface"),
            Map.of("method", "GET", "path", "/postman", "description", "Download Postman collection"),
            Map.of("method", "GET", "path", "/examples", "description", "Interactive request examples for the documented endpoints"),
            Map.of("method", "GET", "path", "/examples/{method}/{path}", "description", "Request examples for one endpoint (requires: method and path path parameters, e.g. /examples/POST/proxy/send)")
        );
    }
    
    /**
     * Gets the configured JSON mapper.
     * 
     * @return The JSON mapper instance
     */
    public ApiAccessGuard getAccessGuard() {
        return accessGuard;
    }

    public JsonMapper getJsonMapper() {
        return jsonMapper;
    }
    

    
    
    
    
    /**
     * Extracts search parameters from the request context.
     * 
     * @param ctx The Javalin context
     * @return Map of search parameters
     */
    Map<String, String> extractSearchParams(io.javalin.http.Context ctx) {
        Map<String, String> searchParams = new HashMap<>();
        
        // Basic filters
        if (ctx.queryParam("url") != null) searchParams.put("url", ctx.queryParam("url"));
        if (ctx.queryParam("url_pattern") != null) searchParams.put("url_pattern", ctx.queryParam("url_pattern"));
        // url matching mode: "contains" (default, substring) or "exact" (anchored equality)
        if (ctx.queryParam("match") != null) searchParams.put("match", ctx.queryParam("match"));
        if (ctx.queryParam("method") != null) searchParams.put("method", ctx.queryParam("method"));
        if (ctx.queryParam("host") != null) searchParams.put("host", ctx.queryParam("host"));
        
        // Support bulk hosts filter (comma-separated)
        if (ctx.queryParam("hosts") != null) searchParams.put("hosts", ctx.queryParam("hosts"));
        
        // Handle multiple hosts parameter (hosts[]=host1&hosts[]=host2)
        List<String> hosts = ctx.queryParams("hosts[]");
        if (hosts != null && !hosts.isEmpty()) {
            searchParams.put("hosts", String.join(",", hosts));
        }
        if (ctx.queryParam("status_code") != null) searchParams.put("status_code", ctx.queryParam("status_code"));
        // Only add session_tag if it's not null and not empty (empty means search all sessions)
        if (ctx.queryParam("session_tag") != null && !ctx.queryParam("session_tag").isEmpty()) {
            searchParams.put("session_tag", ctx.queryParam("session_tag"));
        }
        
        // advanced filters
        if (ctx.queryParam("case_insensitive") != null) searchParams.put("case_insensitive", ctx.queryParam("case_insensitive"));
        if (ctx.queryParam("start_time") != null) searchParams.put("start_time", ctx.queryParam("start_time"));
        if (ctx.queryParam("end_time") != null) searchParams.put("end_time", ctx.queryParam("end_time"));
        
        // Pagination
        if (ctx.queryParam("limit") != null) searchParams.put("limit", ctx.queryParam("limit"));
        if (ctx.queryParam("offset") != null) searchParams.put("offset", ctx.queryParam("offset"));

        // Result ordering. sort is a column (id, timestamp, method, host, status_code, url);
        // order is asc|desc, or the friendly aliases newest|oldest (timestamp desc|asc). The
        // default is newest-first (timestamp desc), so offset 0 holds the newest rows (#52).
        if (ctx.queryParam("sort") != null) searchParams.put("sort", ctx.queryParam("sort"));
        if (ctx.queryParam("order") != null) searchParams.put("order", ctx.queryParam("order"));
        
        // Stats-specific parameters
        if (ctx.queryParam("host_limit") != null) searchParams.put("host_limit", ctx.queryParam("host_limit"));
        if (ctx.queryParam("all_hosts") != null) searchParams.put("all_hosts", ctx.queryParam("all_hosts"));
        // Time-window bounds (epoch-ms or ISO 8601): since is exclusive, until inclusive (#54)
        if (ctx.queryParam("since") != null) searchParams.put("since", ctx.queryParam("since"));
        if (ctx.queryParam("until") != null) searchParams.put("until", ctx.queryParam("until"));
        
        // Tag and comment filtering
        if (ctx.queryParam("tags") != null) searchParams.put("tags", ctx.queryParam("tags"));
        if (ctx.queryParam("has_tags") != null) searchParams.put("has_tags", ctx.queryParam("has_tags"));
        if (ctx.queryParam("has_comments") != null) searchParams.put("has_comments", ctx.queryParam("has_comments"));
        if (ctx.queryParam("comment") != null) searchParams.put("comment", ctx.queryParam("comment"));
        
        return searchParams;
    }
    
    
    
    
    
    
    
    
    /**
     * Re-encodes the captured body fields of each traffic record so the response
     * is valid JSON regardless of the captured content. A UTF-8 body stays a
     * readable string (control characters are escaped by the JSON serializer); a
     * binary/non-UTF-8 body is Base64-encoded. A {@code *_encoding} discriminator
     * field is added alongside each body field.
     */
    void annotateRecords(List<Map<String, Object>> records) {
        if (records == null) {
            return;
        }
        for (Map<String, Object> record : records) {
            annotateRecordBody(record, "body", "body_encoding", "body_truncated");
            annotateRecordBody(record, "response_body", "response_body_encoding", "response_body_truncated");
            annotateRecordHeaders(record, "headers", "headers_list");
            annotateRecordHeaders(record, "response_headers", "response_headers_list");
            record.put("max_stored_content_chars", config.getMaxStoredContentChars());
        }
    }

    /**
     * Encodes a stored body and reports whether it hit the storage ceiling. A
     * capped body is flagged rather than marked inline: the store never writes
     * a marker into captured content, so a client cannot tell a complete body
     * from a trimmed one by inspecting it (#20).
     */
    private void annotateRecordBody(Map<String, Object> record, String bodyKey, String encodingKey,
            String truncatedKey) {
        Object value = record.get(bodyKey);
        if (value instanceof String s) {
            record.put(truncatedKey, StoredText.isCapped(s, config.getMaxStoredContentChars()));
            BodyCodec.putEncoded(record, bodyKey, encodingKey, BodyCodec.encodeStoredString(s));
        }
    }

    /**
     * Adds a structured {@code *_list} array of {@code {name, value}} alongside a
     * stored header string, so clients read individual headers without
     * re-parsing the blob. The original string field is left unchanged.
     */
    private void annotateRecordHeaders(Map<String, Object> record, String headerKey, String listKey) {
        Object value = record.get(headerKey);
        if (value instanceof String s) {
            record.put(listKey, HeaderList.fromStoredString(s));
        }
    }

    
    
    
    
    /**
     * Registers collaborator-related routes.
     */
    private void registerCollaboratorRoutes(Javalin app) {
        // Delegate to CollaboratorRouteRegistrar with a shared, API-pollable client
        com.burp2api.services.CollaboratorService collaboratorService =
            new com.burp2api.services.CollaboratorService(api);
        CollaboratorRouteRegistrar collaboratorRegistrar =
            new CollaboratorRouteRegistrar(api, databaseService, config, collaboratorService);
        collaboratorRegistrar.registerRoutes(app);
    }
    
    /**
     * Registers session management routes for handling session tags.
     */
    private void registerSessionRoutes(Javalin app) {
        // Delegate to SessionRouteRegistrar
        SessionRouteRegistrar sessionRegistrar = new SessionRouteRegistrar(databaseService, config);
        sessionRegistrar.registerRoutes(app);

        // Inspect the per-session_tag cookie jar used by /proxy/send.
        app.get("/session/cookies", ctx -> {
            String sessionTag = sessionTagOrCurrent(ctx.queryParam("session_tag"));
            List<Map<String, Object>> cookies = new ArrayList<>();
            for (com.burp2api.utils.SessionCookieJar.StoredCookie c : cookieJar.snapshot(sessionTag)) {
                Map<String, Object> data = new HashMap<>();
                data.put("name", c.name());
                data.put("value", c.value());
                data.put("domain", c.domain());
                data.put("path", c.path());
                data.put("secure", c.secure());
                data.put("http_only", c.httpOnly());
                data.put("host_only", c.hostOnly());
                cookies.add(data);
            }
            ctx.json(Map.of(
                "session_tag", sessionTag,
                "cookies", cookies,
                "count", cookies.size(),
                "timestamp", System.currentTimeMillis()
            ));
        });

        // Reset (clear) the jar for a session tag.
        app.delete("/session/cookies", ctx -> {
            String sessionTag = sessionTagOrCurrent(ctx.queryParam("session_tag"));
            int cleared = cookieJar.snapshot(sessionTag).size();
            cookieJar.reset(sessionTag);
            ctx.json(Map.of(
                "session_tag", sessionTag,
                "cleared", cleared,
                "message", "Session cookie jar cleared",
                "timestamp", System.currentTimeMillis()
            ));
        });

        // Seed the jar for a session tag from cookies reconstructed from
        // captured proxy traffic for seed_host.
        app.post("/session/cookies", ctx -> {
            if (!checkDatabaseAvailable(ctx)) return;
            try {
                @SuppressWarnings("unchecked")
                Map<String, Object> requestData = JsonBody.readObject(ctx);
                if (requestData == null) {
                    return;
                }
                String seedHost = (String) requestData.get("seed_host");
                if (seedHost == null || seedHost.isBlank()) {
                    ctx.status(400).json(Map.of(
                        "error", "Missing seed_host",
                        "message", "Provide 'seed_host' to seed the jar from captured traffic",
                        "example", Map.of("session_tag", "my_session", "seed_host", "app.example.com")
                    ));
                    return;
                }
                String sessionTag = sessionTagOrCurrent((String) requestData.get("session_tag"));
                ReconstructedCookies reconstructed = reconstructCookiesForHost(seedHost.trim());
                int seeded = cookieJar.seed(sessionTag, reconstructed.result().cookies());
                ctx.json(Map.of(
                    "session_tag", sessionTag,
                    "seed_host", seedHost.trim(),
                    "seeded", seeded,
                    "exchanges_examined", reconstructed.exchangesExamined(),
                    "timestamp", System.currentTimeMillis()
                ));
            } catch (Exception e) {
                logger.error("Failed to seed session cookie jar", e);
                ctx.status(500).json(Map.of(
                    "error", "Failed to seed session cookie jar",
                    "message", ErrorMessages.forClient(e)
                ));
            }
        });
    }

    /** Returns the supplied session tag, or the configured current tag when blank. */
    private String sessionTagOrCurrent(String sessionTag) {
        return (sessionTag == null || sessionTag.isBlank()) ? config.getSessionTag() : sessionTag;
    }
    
    
    /**
     * Extract host from URL string
     */
    /**
     * Validates that {@code url} is an absolute http(s) URL suitable for
     * {@link burp.api.montoya.http.message.requests.HttpRequest#httpRequestFromUrl}.
     * Returns {@code null} when valid, otherwise a human-readable reason.
     *
     * <p>The Montoya API rejects a non-URL token (e.g. {@code "--help"}) with an
     * opaque {@code IllegalArgumentException}; validating here lets callers
     * answer with a clean 400 instead of a 500 + stack trace. Static and
     * dependency-free so it is unit-testable without a live Burp.
     */
    static String validateHttpUrl(String url) {
        if (url == null || url.isBlank()) {
            return "url is required and must be a non-empty string";
        }
        final java.net.URI uri;
        try {
            uri = java.net.URI.create(url.trim());
        } catch (IllegalArgumentException e) {
            return "url is not a valid URL: " + url;
        }
        String scheme = uri.getScheme();
        if (scheme == null
                || !(scheme.equalsIgnoreCase("http") || scheme.equalsIgnoreCase("https"))) {
            return "url must be an absolute http:// or https:// URL: " + url;
        }
        if (uri.getHost() == null || uri.getHost().isBlank()) {
            return "url must include a host: " + url;
        }
        return null;
    }

    public String extractHostFromUrl(String url) {
        if (url == null || url.trim().isEmpty()) {
            return "";
        }
        
        try {
            // Remove protocol if present
            if (url.startsWith("http://")) {
                url = url.substring(7);
            } else if (url.startsWith("https://")) {
                url = url.substring(8);
            }
            
            // Extract host (before first slash or colon for port)
            int slashIndex = url.indexOf('/');
            int colonIndex = url.indexOf(':');
            
            int endIndex = url.length();
            if (slashIndex != -1) {
                endIndex = Math.min(endIndex, slashIndex);
            }
            if (colonIndex != -1) {
                endIndex = Math.min(endIndex, colonIndex);
            }
            
            return url.substring(0, endIndex);
        } catch (Exception e) {
            logger.warn("Failed to extract host from URL: {}", url, e);
            return "";
        }
    }

    /**
     * Extracts the request path (defaulting to "/") from a URL string.
     */
    private String extractPathFromUrl(String url) {
        if (url == null) {
            return "/";
        }
        try {
            String path = java.net.URI.create(url).getRawPath();
            return (path == null || path.isEmpty()) ? "/" : path;
        } catch (Exception e) {
            return "/";
        }
    }

    /**
     * Merges the session cookie jar's cookies for {@code sessionTag} into the
     * request's Cookie header (caller-supplied cookies win) for a request to
     * {@code url} / {@code host}. Returns the request unchanged when the jar
     * contributes nothing.
     */
    burp.api.montoya.http.message.requests.HttpRequest applyCookieJar(
            burp.api.montoya.http.message.requests.HttpRequest httpRequest,
            String sessionTag, String url, String host) {
        String callerCookie = httpRequest.hasHeader("Cookie") ? httpRequest.headerValue("Cookie") : null;
        boolean https = url != null && url.toLowerCase().startsWith("https");
        String path = extractPathFromUrl(url);
        String merged = cookieJar.buildCookieHeader(sessionTag, host, path, https, callerCookie);
        if (merged == null || merged.isEmpty()) {
            return httpRequest;
        }
        return applyHeader(httpRequest, "Cookie", merged);
    }

    /**
     * Adds or updates a request header. Montoya's {@code withUpdatedHeader} only
     * updates a header that already exists; it does not add an absent one, so a
     * header the base request lacks (notably {@code Cookie}, which
     * {@code httpRequestFromUrl} never includes) would otherwise be silently
     * dropped before send. Use this wherever caller- or jar-supplied headers are
     * applied so novel headers actually reach the wire.
     */
    private static burp.api.montoya.http.message.requests.HttpRequest applyHeader(
            burp.api.montoya.http.message.requests.HttpRequest request, String name, String value) {
        return request.hasHeader(name)
            ? request.withUpdatedHeader(name, value)
            : request.withAddedHeader(name, value);
    }

    /** True for HTTP status codes that carry a Location redirect. */
    static boolean isRedirectStatus(int status) {
        return status == 301 || status == 302 || status == 303 || status == 307 || status == 308;
    }

    /**
     * Resolves a redirect {@code Location} (absolute or relative) against the
     * current request URL. Returns null when it cannot be resolved.
     */
    String resolveRedirectUrl(String baseUrl, String location) {
        try {
            return java.net.URI.create(baseUrl).resolve(location).toString();
        } catch (Exception e) {
            logger.warn("Failed to resolve redirect '{}' against '{}'", location, baseUrl);
            return null;
        }
    }

    /**
     * Parses the {@code max_redirects} option: default 5, clamped to 0..10.
     */
    int parseMaxRedirects(Object raw) {
        int value = 5;
        if (raw instanceof Number n) {
            value = n.intValue();
        } else if (raw instanceof String s && !s.isBlank()) {
            try {
                value = Integer.parseInt(s.trim());
            } catch (NumberFormatException ignored) {
                // keep default
            }
        }
        return Math.max(0, Math.min(value, 10));
    }

    
    
    /**
     * Get event broadcaster
     */
    public EventBroadcaster getEventBroadcaster() {
        return eventBroadcaster;
    }
    
    /**
     * Shutdown method
     */
    public void shutdown() {
        logger.info("RouteHandler shutting down");
        // Cleanup logic would go here
    }
    
    
    /**
     * Refuses an annotation whose id cannot be trusted to mean one request.
     *
     * <p>Clients address traffic by the {@code proxy_traffic.id} the read
     * endpoints return, but tags and comments are stored on {@code traffic_meta},
     * which numbers its rows independently. Where the two disagree, writing the
     * annotation would label a different captured request and still report
     * success, so the request is rejected instead (#21).
     *
     * @return true when the caller must stop; a response has already been sent
     */
    /**
     * Parses an optional replay expectation (<code>{method?, url?}</code>) that a
     * caller uses to assert which request an id must resolve to, so a stray id
     * (e.g. an old <code>traffic_meta.id</code>) is refused rather than silently
     * replaying a different request (#28).
     *
     * @return the expected method/url (either key may be absent), or null if none
     */
    @SuppressWarnings("unchecked")
    private Map<String, String> parseExpect(Object raw) {
        if (!(raw instanceof Map)) {
            return null;
        }
        Map<?, ?> obj = (Map<?, ?>) raw;
        Map<String, String> expect = new HashMap<>();
        Object method = obj.get("method");
        Object url = obj.get("url");
        if (method != null) {
            expect.put("method", method.toString());
        }
        if (url != null) {
            expect.put("url", url.toString());
        }
        return expect.isEmpty() ? null : expect;
    }

    /**
     * Reject an annotation whose {@code proxy_traffic.id} names no captured
     * request (404). The misaligned-id case the stopgap once refused with 409 no
     * longer arises: annotations resolve through {@code proxy_traffic_id} and land
     * on the correct request instead (#21).
     */
    boolean rejectUnknownTrafficId(Context ctx, long requestId) {
        if (databaseService.proxyTrafficExists(requestId)) {
            return false;
        }
        ctx.status(404).json(Map.of(
            "success", false,
            "error", "Unknown request_id",
            "request_id", requestId,
            "message", "No proxy traffic record has this id"
        ));
        return true;
    }

    /**
     * Apply request intercept rules manually for /proxy/send requests
     */
    burp.api.montoya.http.message.requests.HttpRequest applyRequestInterceptRules(
            burp.api.montoya.http.message.requests.HttpRequest request) {
        try {
            Map<String, Map<String, Object>> rules = proxyInterceptionService.getAllRules();
            
            burp.api.montoya.http.message.requests.HttpRequest modifiedRequest = request;
            
            for (Map.Entry<String, Map<String, Object>> entry : rules.entrySet()) {
                Map<String, Object> rule = entry.getValue();
                
                // Only process REQUEST type rules that are enabled
                if (!"REQUEST".equals(rule.get("type")) || !Boolean.TRUE.equals(rule.get("enabled"))) {
                    continue;
                }
                
                // Check if condition matches
                if (matchesRequestCondition(rule, request)) {
                    // Apply the action
                    modifiedRequest = applyRequestAction(rule, modifiedRequest);
                    logger.debug("Applied API request rule '{}' to {}", rule.get("name"), request.url());
                }
            }
            
            return modifiedRequest;
            
        } catch (Exception e) {
            logger.error("Error applying request intercept rules to /proxy/send request", e);
            return request;
        }
    }
    
    /**
     * Apply response intercept rules manually for /proxy/send responses
     */
    HttpResponse applyResponseInterceptRules(HttpResponse response) {
        try {
            Map<String, Map<String, Object>> rules = proxyInterceptionService.getAllRules();
            
            HttpResponse modifiedResponse = response;
            
            for (Map.Entry<String, Map<String, Object>> entry : rules.entrySet()) {
                Map<String, Object> rule = entry.getValue();
                
                // Only process RESPONSE type rules that are enabled
                if (!"RESPONSE".equals(rule.get("type")) || !Boolean.TRUE.equals(rule.get("enabled"))) {
                    continue;
                }
                
                // Check if condition matches
                if (matchesResponseCondition(rule, response)) {
                    // Apply the action
                    modifiedResponse = applyResponseAction(rule, modifiedResponse);
                    logger.debug("Applied API response rule '{}' to status {}", rule.get("name"), response.statusCode());
                }
            }
            
            return modifiedResponse;
            
        } catch (Exception e) {
            logger.error("Error applying response intercept rules to /proxy/send response", e);
            return response;
        }
    }
    
    /**
     * Check if request matches rule conditions (simplified version of ProxyInterceptionService logic)
     */
    private boolean matchesRequestCondition(Map<String, Object> rule, burp.api.montoya.http.message.requests.HttpRequest request) {
        try {
            Map<String, Object> conditions = (Map<String, Object>) rule.get("conditions");
            String conditionType = (String) conditions.get("type");
            
            if (conditionType == null) return false;
            
            switch (conditionType.toLowerCase()) {
                case "url_contains":
                    String urlPattern = (String) conditions.get("value");
                    return urlPattern != null && request.url().toLowerCase().contains(urlPattern.toLowerCase());
                    
                case "method_equals":
                    String methodPattern = (String) conditions.get("value");
                    return methodPattern != null && methodPattern.equalsIgnoreCase(request.method());
                    
                case "all":
                    return true;
                    
                case "none":
                    return false;
                    
                default:
                    return false;
            }
        } catch (Exception e) {
            logger.error("Error matching request condition", e);
            return false;
        }
    }
    
    /**
     * Check if response matches rule conditions (simplified version of ProxyInterceptionService logic)
     */
    private boolean matchesResponseCondition(Map<String, Object> rule, HttpResponse response) {
        try {
            Map<String, Object> conditions = (Map<String, Object>) rule.get("conditions");
            String conditionType = (String) conditions.get("type");
            
            if (conditionType == null) return false;
            
            switch (conditionType.toLowerCase()) {
                case "status_equals":
                    Integer statusCode = (Integer) conditions.get("value");
                    return statusCode != null && statusCode == response.statusCode();
                    
                case "all":
                    return true;
                    
                case "none":
                    return false;
                    
                default:
                    return false;
            }
        } catch (Exception e) {
            logger.error("Error matching response condition", e);
            return false;
        }
    }
    
    /**
     * Apply action to request (simplified version of ProxyInterceptionService logic)
     */
    private burp.api.montoya.http.message.requests.HttpRequest applyRequestAction(Map<String, Object> rule, burp.api.montoya.http.message.requests.HttpRequest request) {
        try {
            Map<String, Object> actions = (Map<String, Object>) rule.get("actions");
            String actionType = (String) actions.get("type");
            
            if (actionType == null) return request;
            
            switch (actionType.toLowerCase()) {
                case "add_header":
                    String headerName = (String) actions.get("header_name");
                    String headerValue = (String) actions.get("value");
                    if (headerName != null && headerValue != null) {
                        return request.withAddedHeader(headerName, headerValue);
                    }
                    break;
                    
                case "replace_header":
                    String replaceHeaderName = (String) actions.get("header_name");
                    String replaceHeaderValue = (String) actions.get("value");
                    if (replaceHeaderName != null && replaceHeaderValue != null) {
                        return request.withUpdatedHeader(replaceHeaderName, replaceHeaderValue);
                    }
                    break;
            }
        } catch (Exception e) {
            logger.error("Error applying request action", e);
        }
        return request;
    }
    
    /**
     * Apply action to response (simplified version of ProxyInterceptionService logic) 
     */
    private HttpResponse applyResponseAction(Map<String, Object> rule, HttpResponse response) {
        try {
            Map<String, Object> actions = (Map<String, Object>) rule.get("actions");
            String actionType = (String) actions.get("type");
            
            if (actionType == null) return response;
            
            switch (actionType.toLowerCase()) {
                case "add_header":
                    String headerName = (String) actions.get("header_name");
                    String headerValue = (String) actions.get("value");
                    if (headerName != null && headerValue != null) {
                        return response.withAddedHeader(headerName, headerValue);
                    }
                    break;
                    
                case "replace_header":
                    String replaceHeaderName = (String) actions.get("header_name");
                    String replaceHeaderValue = (String) actions.get("value");
                    if (replaceHeaderName != null && replaceHeaderValue != null) {
                        return response.withUpdatedHeader(replaceHeaderName, replaceHeaderValue);
                    }
                    break;
            }
        } catch (Exception e) {
            logger.error("Error applying response action", e);
        }
        return response;
    }
}
