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
 * Body-search, replay-lineage, cURL-export and raw-capture routes.
 * Extracted verbatim from {@link RouteHandler}; shared helpers are reached through it.
 */
class TrafficMetadataRouteRegistrar {
    private static final Logger logger = LoggerFactory.getLogger(TrafficMetadataRouteRegistrar.class);

    private final RouteHandler handler;
    private final DatabaseService databaseService;
    private final ApiConfig config;

    TrafficMetadataRouteRegistrar(RouteHandler handler) {
        this.handler = handler;
        this.databaseService = handler.databaseService;
        this.config = handler.config;
    }

    /**
     * Registers traffic metadata routes for tagging, commenting, and replay functionality.
     */
    void registerTrafficMetadataRoutes(Javalin app) {
        //=================================================================================
        // TRAFFIC METADATA ROUTES - Tagging, Comments, Replay
        //=================================================================================
        
        // OLD ENDPOINTS REMOVED - Now defined earlier to fix routing issue
        
        
        //=================================================================================
        // REQUEST BODY SEARCH
        //=================================================================================
        
        // Search request bodies using FTS5
        app.get("/proxy/search/request-body", ctx -> {
            if (!handler.checkDatabaseAvailable(ctx)) return;
            
            try {
                String query = ctx.queryParam("q");
                if (query == null) {
                    query = ctx.queryParam("query"); // Fallback for backward compatibility
                }
                if (query == null || query.trim().isEmpty()) {
                    ctx.status(400).json(Map.of(
                        "error", "Missing query parameter",
                        "message", "q parameter is required for request body search"
                    ));
                    return;
                }
                
                int limit = Integer.parseInt(ctx.queryParam("limit") != null ? ctx.queryParam("limit") : "100");
                int offset = Integer.parseInt(ctx.queryParam("offset") != null ? ctx.queryParam("offset") : "0");
                
                List<Map<String, Object>> results = databaseService.searchRequestBodies(query, limit, offset);
                
                Map<String, Object> response = new HashMap<>();
                response.put("results", results);
                response.put("count", results.size());
                response.put("query", query);
                response.put("limit", limit);
                response.put("offset", offset);
                response.put("fts5_available", databaseService.getConnection() != null && 
                    databaseService.getDatabasePerformanceMetrics().containsKey("request_fts5_available"));
                
                ctx.json(response);
                
            } catch (Exception e) {
                logger.error("Failed to search request bodies", e);
                ctx.status(500).json(Map.of(
                    "error", "Failed to search request bodies",
                    "message", ErrorMessages.forClient(e)
                ));
            }
        });

        // #12: response-body full-text search. The response_index FTS5 table was
        // trigger-maintained for every normalized capture but had no consumer, so
        // this endpoint did not exist and "search response bodies" returned nothing
        // (a 404). Mirrors /proxy/search/request-body; matches by value (e.g. a
        // resource id echoed in an HTTP/2 response) and resolves hits to the public
        // proxy_traffic.id space for replay.
        app.get("/proxy/search/response-body", ctx -> {
            if (!handler.checkDatabaseAvailable(ctx)) return;

            try {
                String query = ctx.queryParam("q");
                if (query == null) {
                    query = ctx.queryParam("query"); // Fallback for backward compatibility
                }
                if (query == null || query.trim().isEmpty()) {
                    ctx.status(400).json(Map.of(
                        "error", "Missing query parameter",
                        "message", "q parameter is required for response body search"
                    ));
                    return;
                }

                int limit = Integer.parseInt(ctx.queryParam("limit") != null ? ctx.queryParam("limit") : "100");
                int offset = Integer.parseInt(ctx.queryParam("offset") != null ? ctx.queryParam("offset") : "0");

                List<Map<String, Object>> results = databaseService.searchResponseBodies(query, limit, offset);

                Map<String, Object> response = new HashMap<>();
                response.put("results", results);
                response.put("count", results.size());
                response.put("query", query);
                response.put("limit", limit);
                response.put("offset", offset);
                response.put("fts5_available",
                    Boolean.TRUE.equals(databaseService.getDatabasePerformanceMetrics().get("fts5_available")));

                ctx.json(response);

            } catch (Exception e) {
                logger.error("Failed to search response bodies", e);
                ctx.status(500).json(Map.of(
                    "error", "Failed to search response bodies",
                    "message", ErrorMessages.forClient(e)
                ));
            }
        });

        //=================================================================================
        // SAVED QUERIES MANAGEMENT
        //=================================================================================
        
        //=================================================================================
        // REPLAY LINEAGE TRACKING
        //=================================================================================
        
        // Get replay lineage - find all requests replayed from an original
        app.get("/proxy/replay/lineage/{id}", ctx -> {
            if (!handler.checkDatabaseAvailable(ctx)) return;
            
            try {
                long originalRequestId = Long.parseLong(ctx.pathParam("id"));
                
                List<Map<String, Object>> replayedRequests = databaseService.getReplayedFrom(originalRequestId);
                
                Map<String, Object> response = new HashMap<>();
                response.put("original_request_id", originalRequestId);
                response.put("replayed_requests", replayedRequests);
                response.put("replay_count", replayedRequests.size());
                
                ctx.json(response);
                
            } catch (NumberFormatException e) {
                ctx.status(400).json(Map.of(
                    "error", "Invalid request ID",
                    "message", "Request ID must be a valid number"
                ));
            } catch (Exception e) {
                logger.error("Failed to get replay lineage", e);
                ctx.status(500).json(Map.of(
                    "error", "Failed to get replay lineage",
                    "message", ErrorMessages.forClient(e)
                ));
            }
        });
    }

    /**
     * Registers curl generation routes for converting requests to curl commands.
     */
    void registerCurlGeneratorRoutes(Javalin app) {
        //=================================================================================
        // CURL GENERATOR ROUTES - Convert requests to curl commands
        //=================================================================================
        
        // Generate curl command for a specific request
        app.get("/proxy/request/{id}/curl", ctx -> {
            if (!handler.checkDatabaseAvailable(ctx)) return;
            
            try {
                long requestId = Long.parseLong(ctx.pathParam("id"));
                
                // Get optional formatting parameters
                boolean redact = "true".equals(ctx.queryParam("redact"));
                boolean pretty = "true".equals(ctx.queryParam("pretty")); 
                String shell = ctx.queryParam("shell"); // bash, powershell, etc.
                boolean includeMetadata = "true".equals(ctx.queryParam("metadata"));
                
                // Generate curl command using proper utility
                Map<String, Object> curl = generateBasicCurl(requestId);

                if (curl != null) {
                    Object resolvedId = curl.get("resolved_id");
                    String resolvedVia = (String) curl.get("resolved_via");
                    Map<String, Object> response = new HashMap<>();
                    response.put("curl_command", curl.get("curl"));
                    // request_id echoes the public proxy_traffic.id the curl was
                    // built from; when the caller passed an internal traffic_meta
                    // id, resolved_via flags that and request_id names the id to
                    // reuse for /proxy/replay and friends (#22).
                    response.put("request_id", resolvedId != null ? resolvedId : requestId);
                    response.put("requested_id", requestId);
                    response.put("resolved_via", resolvedVia != null ? resolvedVia : "id");
                    response.put("options", Map.of(
                        "redacted", redact,
                        "pretty_printed", pretty,
                        "shell", shell != null ? shell : "bash",
                        "include_metadata", includeMetadata
                    ));

                    ctx.json(response);
                } else {
                    ctx.status(404).json(Map.of(
                        "error", "Request not found",
                        "message", "No captured request resolves to ID " + requestId
                            + " in the proxy_traffic id space that GET /proxy/search returns, "
                            + "and it is not an internal traffic_meta id with a linked capture. "
                            + "Confirm the id via GET /proxy/search, or reconstruct the request "
                            + "from that row's headers_list."
                    ));
                }
                
            } catch (NumberFormatException e) {
                ctx.status(400).json(Map.of(
                    "error", "Invalid request ID", 
                    "message", "Request ID must be a valid number"
                ));
            } catch (Exception e) {
                logger.error("Failed to generate curl command", e);
                ctx.status(500).json(Map.of(
                    "error", "Failed to generate curl command",
                    "message", ErrorMessages.forClient(e)
                ));
            }
        });

        // #24: byte-exact raw request/response for a stored row. The flattened
        // headers/body columns are a lossy projection (comma-valued headers can
        // shred, bodies round-trip through an ISO-8859-1 char cap); this serves
        // the exact wire bytes, base64-encoded, so a client decode reproduces
        // what Burp sent/received. A pre-v12 or over-cap row reports present:false.
        app.get("/proxy/history/{id}/raw", ctx -> {
            if (!handler.checkDatabaseAvailable(ctx)) return;

            try {
                long id = Long.parseLong(ctx.pathParam("id"));
                DatabaseService.RawCaptureRow raw = databaseService.getRawCapture(id);

                if (raw == null) {
                    ctx.status(404).json(Map.of(
                        "error", "Request not found",
                        "message", "No traffic record found with ID: " + id
                    ));
                    return;
                }

                boolean requestPresent = raw.requestRaw != null;
                boolean responsePresent = raw.responseRaw != null;

                Map<String, Object> response = new HashMap<>();
                response.put("id", id);
                response.put("request_raw_present", requestPresent);
                response.put("response_raw_present", responsePresent);
                response.put("request_raw_omitted", raw.requestRawOmitted);
                response.put("response_raw_omitted", raw.responseRawOmitted);
                response.put("request_raw_b64",
                    requestPresent ? java.util.Base64.getEncoder().encodeToString(raw.requestRaw) : null);
                response.put("response_raw_b64",
                    responsePresent ? java.util.Base64.getEncoder().encodeToString(raw.responseRaw) : null);
                response.put("max_raw_bytes", config.getMaxRawBytes());

                if (!requestPresent && !responsePresent) {
                    response.put("note", (raw.requestRawOmitted || raw.responseRawOmitted)
                        ? "Raw capture omitted: message exceeded max_raw_bytes."
                        : "No raw capture for this row (captured before raw storage was added, "
                          + "or through a path that only had a reconstructed string).");
                }

                ctx.json(response);

            } catch (NumberFormatException e) {
                ctx.status(400).json(Map.of(
                    "error", "Invalid request ID",
                    "message", "Request ID must be a valid number"
                ));
            } catch (Exception e) {
                logger.error("Failed to read raw capture", e);
                ctx.status(500).json(Map.of(
                    "error", "Failed to read raw capture",
                    "message", ErrorMessages.forClient(e)
                ));
            }
        });
    }

    /**
     * Generate basic curl command for a request ID
     */
    private Map<String, Object> generateBasicCurl(long requestId) {
        try {
            // Get full request data from database. The lookup resolves the public
            // proxy_traffic.id /proxy/search returns and, on a miss, an internal
            // traffic_meta.id via its proxy_traffic_id link (#22).
            Map<String, Object> requestData = databaseService.getFullRequestDataForCurl(requestId);
            if (requestData == null) {
                logger.warn("No request found for ID: {}", requestId);
                return null;
            }

            // Convert database record to CurlGenerator.RequestData. getFullRequestDataForCurl
            // returns the request columns as request_headers/request_body; reading headers/body
            // here silently produced a curl command with no -H and no -d.
            CurlGenerator.RequestData curRequest = new CurlGenerator.RequestData(
                (String) requestData.get("method"),
                (String) requestData.get("url"),
                (String) requestData.get("request_headers"),
                (String) requestData.get("request_body"),
                (String) requestData.get("content_type")
            );

            // Generate curl command using the proper utility
            String curl = CurlGenerator.buildCurlCommand(curRequest);
            if (curl == null) {
                return null;
            }
            Map<String, Object> result = new HashMap<>();
            result.put("curl", curl);
            result.put("resolved_id", requestData.get("resolved_id"));
            result.put("resolved_via", requestData.get("resolved_via"));
            return result;
        } catch (Exception e) {
            logger.error("Failed to generate curl command for request {}: {}", requestId, e.getMessage());
            return null;
        }
    }
}
