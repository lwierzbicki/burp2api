package com.burp2api.handlers;

import com.burp2api.utils.ErrorMessages;
import com.burp2api.utils.ExportLimit;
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
 * Proxy traffic routes: search, history, send, upload/import, annotations, stats and HAR/CSV export.
 * Extracted verbatim from {@link RouteHandler}; shared helpers are reached through it.
 */
class ProxyRouteRegistrar {
    private static final Logger logger = LoggerFactory.getLogger(ProxyRouteRegistrar.class);

    private final RouteHandler handler;
    private final MontoyaApi api;
    private final DatabaseService databaseService;
    private final ApiConfig config;
    private final ObjectMapper objectMapper;
    private final com.burp2api.utils.SessionCookieJar cookieJar;

    ProxyRouteRegistrar(RouteHandler handler) {
        this.handler = handler;
        this.api = handler.api;
        this.databaseService = handler.databaseService;
        this.config = handler.config;
        this.objectMapper = handler.objectMapper;
        this.cookieJar = handler.cookieJar;
    }

    /**
     * Registers proxy-related routes.
     */
    void registerProxyRoutes(Javalin app) {
        // Enhanced search proxy traffic with features
        app.get("/proxy/search", ctx -> {
            if (!handler.checkDatabaseAvailable(ctx)) return;

            Map<String, String> searchParams = handler.extractSearchParams(ctx);

            // Handle session_tag parameter - default to searching all sessions
            String explicitSessionTag = ctx.queryParam("session_tag");
            if (explicitSessionTag != null && !explicitSessionTag.isEmpty()) {
                // Specific session tag provided - use it
                searchParams.put("session_tag", explicitSessionTag);
            }
            // If no session_tag or empty session_tag - search all sessions (don't add filter)

            // Always answer with a JSON body: a search failure must surface as a JSON
            // error, never a bare closed connection the client has to guess at (#52).
            try {
                // Get search results
                List<Map<String, Object>> results = databaseService.searchTraffic(searchParams);
                handler.annotateRecords(results);

                // Get total count for pagination
                long totalCount = databaseService.getSearchCount(searchParams);

                // Build response with pagination metadata
                Map<String, Object> response = new HashMap<>();
                response.put("results", results);
                response.put("count", results.size());
                response.put("total_count", totalCount);
                response.put("filters", searchParams);

                // Add pagination metadata
                if (searchParams.containsKey("limit") || searchParams.containsKey("offset")) {
                    Map<String, Object> pagination = new HashMap<>();
                    int limit = searchParams.containsKey("limit") ? Integer.parseInt(searchParams.get("limit")) : 1000;
                    int offset = searchParams.containsKey("offset") ? Integer.parseInt(searchParams.get("offset")) : 0;

                    pagination.put("limit", limit);
                    pagination.put("offset", offset);
                    pagination.put("total_pages", (totalCount + limit - 1) / limit);
                    pagination.put("current_page", (offset / limit) + 1);
                    pagination.put("has_next", offset + limit < totalCount);
                    pagination.put("has_previous", offset > 0);

                    response.put("pagination", pagination);
                }

                ctx.json(response);
            } catch (NumberFormatException e) {
                ctx.status(400).json(Map.of(
                    "error", "Invalid pagination parameter",
                    "message", "limit and offset must be integers"
                ));
            } catch (Exception e) {
                logger.error("Failed to search proxy traffic", e);
                ctx.status(500).json(Map.of(
                    "error", "Search failed",
                    "message", String.valueOf(ErrorMessages.forClient(e))
                ));
            }
        });
        
        // Download endpoint for exporting search results
        app.get("/proxy/search/download", ctx -> {
            String format = ctx.queryParam("format");
            if (format == null) {
                format = "json";
            }
            format = format.toLowerCase();
            
            if (!format.equals("json") && !format.equals("csv")) {
                ctx.status(400).json(Map.of(
                    "error", "Invalid format",
                    "message", "Format must be 'json' or 'csv'",
                    "supported_formats", List.of("json", "csv")
                ));
                return;
            }
            
            Map<String, String> searchParams = handler.extractSearchParams(ctx);
            
            // An export returns every matching row: limit/offset are ignored. max_rows is
            // the explicit, opt-in cap, and a capped export reports that it was cut short.
            ExportLimit exportLimit;
            try {
                exportLimit = ExportLimit.parse(ctx.queryParam("max_rows"));
            } catch (IllegalArgumentException e) {
                ctx.status(400).json(Map.of(
                    "error", "Invalid max_rows",
                    "message", ErrorMessages.forClient(e)
                ));
                return;
            }
            searchParams.remove("limit");
            searchParams.remove("offset");
            searchParams.remove("max_rows");
            if (exportLimit.isLimited()) {
                searchParams.put("limit", exportLimit.queryLimit());
            }
            
            List<Map<String, Object>> results = databaseService.searchTraffic(searchParams);
            boolean truncated = exportLimit.trim(results);
            searchParams.remove("limit");
            if (format.equals("json")) {
                handler.annotateRecords(results);
            }

            // Set appropriate headers for file download
            String filename = "proxy_traffic_" + System.currentTimeMillis() + "." + format;
            ctx.header("Content-Disposition", "attachment; filename=\"" + filename + "\"");
            ctx.header("X-Export-Rows", String.valueOf(results.size()));
            ctx.header("X-Export-Truncated", String.valueOf(truncated));
            
            if (format.equals("json")) {
                Map<String, Object> exportMetadata = new LinkedHashMap<>();
                exportMetadata.put("timestamp", System.currentTimeMillis());
                exportMetadata.put("total_records", results.size());
                exportMetadata.put("truncated", truncated);
                if (exportLimit.isLimited()) {
                    exportMetadata.put("max_rows", exportLimit.maxRows());
                }
                exportMetadata.put("filters", searchParams);
                Map<String, Object> export = new LinkedHashMap<>();
                export.put("export_metadata", exportMetadata);
                export.put("data", results);
                ctx.contentType("application/json")
                   .result(objectMapper.writeValueAsString(export));
            } else if (format.equals("csv")) {
                ctx.contentType("text/csv")
                   .result(convertToCsv(results));
            }
        });
        
        // Get proxy history (all traffic) - enhanced with pagination and optimized scope filtering
        app.get("/proxy/history", ctx -> {
            if (!handler.checkDatabaseAvailable(ctx)) return;
            
            Map<String, String> searchParams = new HashMap<>();
            
            // Extract pagination parameters with SAFE DEFAULTS for large databases
            String limitParam = ctx.queryParam("limit");
            String offsetParam = ctx.queryParam("offset");
            
            // Default limit to 100 to prevent loading massive datasets accidentally
            int defaultLimit = 100;
            int maxLimit = 10000; // Maximum allowed limit to prevent memory issues
            
            if (limitParam != null) {
                try {
                    int requestedLimit = Integer.parseInt(limitParam);
                    if (requestedLimit > maxLimit) {
                        ctx.status(400).json(Map.of(
                            "error", "Limit too large",
                            "message", String.format("Maximum allowed limit is %d. Use pagination with offset to get more records.", maxLimit),
                            "max_limit", maxLimit,
                            "suggested_usage", String.format("?limit=%d&offset=0, then ?limit=%d&offset=%d, etc.", maxLimit, maxLimit, maxLimit)
                        ));
                        return;
                    }
                    searchParams.put("limit", String.valueOf(requestedLimit));
                } catch (NumberFormatException e) {
                    ctx.status(400).json(Map.of(
                        "error", "Invalid limit parameter",
                        "message", "Limit must be a valid integer"
                    ));
                    return;
                }
            } else {
                // Apply default limit
                searchParams.put("limit", String.valueOf(defaultLimit));
            }
            
            if (offsetParam != null) {
                try {
                    Integer.parseInt(offsetParam); // Validate it's a number
                    searchParams.put("offset", offsetParam);
                } catch (NumberFormatException e) {
                    ctx.status(400).json(Map.of(
                        "error", "Invalid offset parameter", 
                        "message", "Offset must be a valid integer"
                    ));
                    return;
                }
            } else {
                searchParams.put("offset", "0");
            }
            
            // Handle session_tag parameter - default to searching all sessions
            String sessionTag = ctx.queryParam("session_tag");
            if (sessionTag != null && !sessionTag.isEmpty()) {
                // Specific session tag provided - use it
                searchParams.put("session_tag", sessionTag);
            }
            // If no session_tag or empty session_tag - search all sessions (don't add filter)
            
            // Extract scope filtering parameters
            boolean isInScope = "true".equalsIgnoreCase(ctx.queryParam("isInScope"));
            boolean notInScope = "true".equalsIgnoreCase(ctx.queryParam("notInScope"));
            
            if (isInScope && notInScope) {
                ctx.status(400).json(Map.of(
                    "error", "Conflicting scope filters",
                    "message", "Cannot use both 'isInScope=true' and 'notInScope=true' at the same time",
                    "examples", List.of(
                        "?isInScope=true - Show only in-scope traffic",
                        "?notInScope=true - Show only out-of-scope traffic", 
                        "?limit=100&isInScope=true - Paginated in-scope traffic"
                    )
                ));
                return;
            }
            
            // Get database results with proper pagination
            List<Map<String, Object>> allResults = databaseService.searchTraffic(searchParams);
            handler.annotateRecords(allResults);

            // Optimized scope filtering using bulk checking
            List<Map<String, Object>> filteredResults = new ArrayList<>();
            int scopeFilteredCount = 0;
            int cacheHits = 0;
            List<String> urlsToCheck = new ArrayList<>();
            
            if (isInScope || notInScope) {
                // Extract all URLs for bulk scope checking
                urlsToCheck = allResults.stream()
                    .map(record -> (String) record.get("url"))
                    .filter(url -> url != null)
                    .distinct()
                    .collect(java.util.stream.Collectors.toList());
                
                // Use bulk scope checking with cache
                Map<String, Boolean> scopeResults = databaseService.bulkScopeCheck(urlsToCheck, api);
                
                // Apply scope filtering
                for (Map<String, Object> record : allResults) {
                    String url = (String) record.get("url");
                    if (url != null) {
                        Boolean urlInScope = scopeResults.get(url);
                        if (urlInScope != null) {
                            if ((isInScope && urlInScope) || (notInScope && !urlInScope)) {
                                filteredResults.add(record);
                            } else {
                                scopeFilteredCount++;
                            }
                        } else {
                            // Include records where scope check failed
                            filteredResults.add(record);
                        }
                    } else {
                        // Include records without URLs
                        filteredResults.add(record);
                    }
                }
                
                // Calculate cache efficiency  
                cacheHits = urlsToCheck.size() - scopeResults.values().size();
            } else {
                // No scope filtering requested
                filteredResults = allResults;
            }
            
            // Get total count (before scope filtering) for pagination metadata
            long totalCount = databaseService.getSearchCount(searchParams);
            
            Map<String, Object> response = new HashMap<>();
            response.put("history", filteredResults);
            response.put("count", filteredResults.size());
            response.put("total_count_before_scope_filter", totalCount);
            
            // Add performance information for large databases
            Map<String, Object> performanceInfo = new HashMap<>();
            performanceInfo.put("default_limit_applied", limitParam == null);
            performanceInfo.put("max_limit", maxLimit);
            performanceInfo.put("current_limit", searchParams.get("limit"));
            performanceInfo.put("current_offset", searchParams.get("offset"));
            if (limitParam == null) {
                performanceInfo.put("note", String.format("Default limit of %d applied. Use ?limit=N&offset=M for custom pagination", defaultLimit));
            }
            response.put("performance", performanceInfo);
            
            // Add enhanced scope filtering information with performance metrics
            if (isInScope || notInScope) {
                Map<String, Object> scopeInfo = new HashMap<>();
                scopeInfo.put("filter_applied", isInScope ? "in_scope_only" : "out_of_scope_only");
                scopeInfo.put("records_after_scope_filter", filteredResults.size());
                scopeInfo.put("records_filtered_by_scope", scopeFilteredCount);
                scopeInfo.put("scope_check_method", "optimized_bulk_with_cache");
                scopeInfo.put("unique_urls_checked", urlsToCheck.size());
                scopeInfo.put("cache_efficiency", String.format("%.1f%%", cacheHits * 100.0 / Math.max(1, urlsToCheck.size())));
                response.put("scope_filtering", scopeInfo);
            }
            
            // Enhanced pagination metadata 
            Map<String, Object> pagination = new HashMap<>();
            int limit = Integer.parseInt(searchParams.get("limit"));
            int offset = Integer.parseInt(searchParams.get("offset"));
            
            // Note: Pagination is applied to database results, then scope filtering is applied
            // This means the final count may be less than the limit due to scope filtering
            pagination.put("limit", limit);
            pagination.put("offset", offset);
            pagination.put("note", "Pagination applied before scope filtering - final count may be less than limit");
            
            // Calculate pagination based on pre-scope-filter totals
            pagination.put("total_pages_before_scope", (totalCount + limit - 1) / limit);
            pagination.put("current_page", (offset / limit) + 1);
            pagination.put("has_next_before_scope", offset + limit < totalCount);
            pagination.put("has_previous", offset > 0);
            
            // Add navigation hints for large databases
            if (totalCount > 1000) {
                List<String> hints = new ArrayList<>();
                hints.add(String.format("Large database detected (%d total records)", totalCount));
                hints.add(String.format("Use limit=%d for faster queries", maxLimit));
                hints.add("Consider using /proxy/search with filters for better performance");
                pagination.put("large_db_hints", hints);
            }
            
            response.put("pagination", pagination);
            
            ctx.json(response);
        });
        
        //  Replay endpoint - Send raw request and capture response
        app.post("/proxy/send", ctx -> {
            try {
                Map<String, Object> requestData = JsonBody.readObject(ctx);
                if (requestData == null) {
                    return;
                }
                
                // Validate required fields
                if (!requestData.containsKey("method") || !requestData.containsKey("url")) {
                    ctx.status(400).json(Map.of(
                        "error", "Missing required fields",
                        "message", "Both 'method' and 'url' are required",
                        "required_fields", List.of("method", "url")
                    ));
                    return;
                }
                
                String method = (String) requestData.get("method");
                String url = (String) requestData.get("url");

                // Validate the URL up front. httpRequestFromUrl() throws an
                // opaque IllegalArgumentException ("Invalid data", caused by
                // MalformedURLException) on anything that is not an absolute
                // http(s) URL - e.g. an agent that passes a CLI-style token like
                // "--help" as the url. Without this it surfaces as a 500 with a
                // full stack trace; a bad url is client error, so fail fast 400.
                String urlError = RouteHandler.validateHttpUrl(url);
                if (urlError != null) {
                    ctx.status(400).json(Map.of(
                        "error", "Invalid url",
                        "message", urlError
                    ));
                    return;
                }
                // Accept headers as a JSON object, an array of [name, value] pairs,
                // or the legacy CRLF string. Normalize to a block for storage.
                List<HeaderInput.Header> headerList = HeaderInput.parse(requestData.get("headers"));
                String headers = HeaderInput.toBlock(headerList);
                String body = (String) requestData.getOrDefault("body", "");
                String sessionTag = (String) requestData.getOrDefault("session_tag", config.getSessionTag());

                // Session-scoped cookie jar mode: "use" applies+updates the jar,
                // "reset" clears it first, "off"/absent keeps stateless behavior.
                String cookieJarMode = ((String) requestData.getOrDefault("cookie_jar", "off")).toLowerCase();
                boolean useCookieJar = "use".equals(cookieJarMode) || "reset".equals(cookieJarMode);
                if ("reset".equals(cookieJarMode)) {
                    cookieJar.reset(sessionTag);
                }

                // Create HTTP request using Burp API
                String host = handler.extractHostFromUrl(url);
                burp.api.montoya.http.message.requests.HttpRequest httpRequest =
                    burp.api.montoya.http.message.requests.HttpRequest.httpRequestFromUrl(url)
                        .withMethod(method)
                        .withBody(body);

                // Apply caller-supplied headers. Without this, agent-provided auth
                // tokens / content-type would be dropped.
                httpRequest = HeaderInput.applyTo(httpRequest, headerList);

                // Check if Burp API and HTTP service are available
                if (api == null) {
                    ctx.status(503).json(Map.of(
                        "error", "Service Unavailable",
                        "message", "Burp API is not available. Please ensure Burp Suite is fully loaded."
                    ));
                    return;
                }
                
                var httpService = api.http();
                if (httpService == null) {
                    ctx.status(503).json(Map.of(
                        "error", "Service Unavailable",
                        "message", "Burp HTTP service is not available. Please ensure Burp Suite is fully loaded."
                    ));
                    return;
                }
                
                // Process basic request options (advanced features require newer API)
                Map<String, Object> options = (Map<String, Object>) requestData.get("options");

                // Apply the session cookie jar to the outgoing Cookie header before
                // intercept rules run, so rules and Burp see the final request.
                if (useCookieJar) {
                    httpRequest = handler.applyCookieJar(httpRequest, sessionTag, url, host);
                }

                // Apply request intercept rules before sending (if service exists)
                if (handler.proxyInterceptionService != null) {
                    httpRequest = handler.applyRequestInterceptRules(httpRequest);
                }
                
                // Track timing for basic performance monitoring
                long requestStart = System.currentTimeMillis();
                
                // Send request through Burp (with basic options support)
                burp.api.montoya.http.message.HttpRequestResponse response = httpService.sendRequest(httpRequest);
                
                long requestDuration = System.currentTimeMillis() - requestStart;
                
                // Apply response intercept rules after receiving (if service exists)
                if (handler.proxyInterceptionService != null && response.response() != null) {
                    HttpResponse modifiedResponse = handler.applyResponseInterceptRules(response.response());
                    // Create new HttpRequestResponse with modified response
                    response = burp.api.montoya.http.message.HttpRequestResponse.httpRequestResponse(
                        response.request(), modifiedResponse
                    );
                }

                // Ingest Set-Cookie into the jar so the next call under this
                // session_tag carries the (possibly rotated) cookies.
                if (useCookieJar && response.response() != null) {
                    cookieJar.update(sessionTag, host, response.response().headers().toString());
                }

                // Follow redirects when requested, carrying/refreshing the cookie
                // jar each hop so a rotating session token stays fresh through the
                // chain. Each intermediate hop is stored under the session tag.
                boolean followRedirects = Boolean.TRUE.equals(requestData.get("follow_redirects"));
                int maxRedirects = handler.parseMaxRedirects(requestData.get("max_redirects"));
                List<Map<String, Object>> redirectTrail = new ArrayList<>();
                int hops = 0;
                while (followRedirects && hops < maxRedirects && response.response() != null
                        && RouteHandler.isRedirectStatus(response.response().statusCode())) {
                    String location = response.response().headerValue("Location");
                    if (location == null || location.isBlank()) {
                        break;
                    }
                    String nextUrl = handler.resolveRedirectUrl(url, location);
                    if (nextUrl == null) {
                        break;
                    }
                    int fromStatus = response.response().statusCode();

                    // Store the hop we are leaving before advancing.
                    databaseService.storeRawTrafficWithSource(
                        method, url, host, headers, body,
                        response.response().headers().toString(), response.response().bodyToString(),
                        fromStatus, sessionTag, com.burp2api.logging.TrafficSource.API,
                        httpRequest.httpVersion(), response.response().httpVersion(),
                        com.burp2api.models.TimingData.createBasicTiming(0));
                    redirectTrail.add(Map.of("status_code", fromStatus, "from", url, "location", location));

                    // 301/302/303 to a safe method drop the body; 307/308 preserve.
                    if (fromStatus == 303
                            || ((fromStatus == 301 || fromStatus == 302)
                                && !"GET".equalsIgnoreCase(method) && !"HEAD".equalsIgnoreCase(method))) {
                        method = "GET";
                        body = "";
                    }
                    // Redirected requests carry only the cookie jar, not caller
                    // headers (avoids forwarding Authorization across origins).
                    url = nextUrl;
                    host = handler.extractHostFromUrl(url);
                    headers = "";
                    httpRequest = burp.api.montoya.http.message.requests.HttpRequest.httpRequestFromUrl(url)
                        .withMethod(method)
                        .withBody(body);
                    if (useCookieJar) {
                        httpRequest = handler.applyCookieJar(httpRequest, sessionTag, url, host);
                    }
                    if (handler.proxyInterceptionService != null) {
                        httpRequest = handler.applyRequestInterceptRules(httpRequest);
                    }

                    response = httpService.sendRequest(httpRequest);
                    if (handler.proxyInterceptionService != null && response.response() != null) {
                        response = burp.api.montoya.http.message.HttpRequestResponse.httpRequestResponse(
                            response.request(), handler.applyResponseInterceptRules(response.response()));
                    }
                    if (useCookieJar && response.response() != null) {
                        cookieJar.update(sessionTag, host, response.response().headers().toString());
                    }
                    hops++;
                }

                // Store the request and response using normalized schema with timing data
                String requestHttpVersion = httpRequest.httpVersion();
                String responseHttpVersion = response.response().httpVersion();
                
                // Create basic timing data with measured duration
                com.burp2api.models.TimingData timingData = com.burp2api.models.TimingData.createBasicTiming(requestDuration);
                
                long recordId = databaseService.storeRawTrafficWithSource(
                    method, url, host, headers, body,
                    response.response().headers().toString(), response.response().bodyToString(),
                    (int) response.response().statusCode(), sessionTag,
                    com.burp2api.logging.TrafficSource.API, requestHttpVersion, responseHttpVersion,
                    timingData
                );

                // #24: byte-exact wire bytes for the stored row (evidence source).
                if (recordId > 0) {
                    databaseService.setRawBytes(recordId,
                        response.request() != null ? response.request().toByteArray().getBytes() : null,
                        response.response() != null ? response.response().toByteArray().getBytes() : null);
                }

                // Return response data with enhanced information. The body is
                // encoded from the raw response bytes so a UTF-8 body (control
                // chars included) stays readable text while a binary/non-UTF-8
                // body is Base64-encoded rather than corrupted; body_encoding
                // discriminates the two.
                Map<String, Object> responseData = new HashMap<>();
                responseData.put("request_id", recordId);
                BodyCodec.EncodedBody sendBody =
                    BodyCodec.encodeBytes(response.response().body().getBytes());
                Map<String, Object> responseBlock = new HashMap<>();
                responseBlock.put("status_code", response.response().statusCode());
                responseBlock.put("headers", response.response().headers().toString());
                // Structured headers so clients read individual fields (and
                // multi-value headers like Set-Cookie) without re-parsing the blob.
                responseBlock.put("headers_list", HeaderList.fromMontoya(response.response().headers()));
                BodyCodec.putEncoded(responseBlock, "body", "body_encoding", sendBody);
                responseBlock.put("length", response.response().body().length());
                responseBlock.put("http_version", responseHttpVersion);
                responseData.put("response", responseBlock);
                
                // Include timing data if available
                if (timingData != null && timingData.hasAnyTiming()) {
                    Map<String, Object> timingInfo = new HashMap<>();
                    if (timingData.getDnsResolutionTime() != null) {
                        timingInfo.put("dns_resolution_time", timingData.getDnsResolutionTime());
                    }
                    if (timingData.getConnectionTime() != null) {
                        timingInfo.put("connection_time", timingData.getConnectionTime());
                    }
                    if (timingData.getTlsNegotiationTime() != null) {
                        timingInfo.put("tls_negotiation_time", timingData.getTlsNegotiationTime());
                    }
                    if (timingData.getRequestTime() != null) {
                        timingInfo.put("request_time", timingData.getRequestTime());
                    }
                    if (timingData.getResponseTime() != null) {
                        timingInfo.put("response_time", timingData.getResponseTime());
                    }
                    if (timingData.getTotalTime() != null) {
                        timingInfo.put("total_time", timingData.getTotalTime());
                    }
                    responseData.put("timing", timingInfo);
                } else {
                    responseData.put("timing", Map.of("timestamp", System.currentTimeMillis()));
                }
                
                // Include request options used
                if (options != null && !options.isEmpty()) {
                    responseData.put("request_options", options);
                }
                
                // Include protocol information
                responseData.put("protocol_info", Map.of(
                    "request_http_version", requestHttpVersion,
                    "response_http_version", responseHttpVersion
                ));

                // Echo the effective cookie jar mode for observability.
                responseData.put("cookie_jar", cookieJarMode);

                // Include the redirect trail when redirects were followed.
                if (followRedirects && !redirectTrail.isEmpty()) {
                    responseData.put("redirects", redirectTrail);
                }

                ctx.json(responseData);
                
            } catch (Exception e) {
                logger.error("Failed to send/replay request", e);
                ctx.status(500).json(Map.of(
                    "error", "Failed to send request",
                    "message", ErrorMessages.forClient(e)
                ));
            }
        });
        
        //  Upload endpoint for HAR files and raw HTTP logs
        app.post("/proxy/upload", ctx -> {
            try {
                String contentType = ctx.contentType();
                String sessionTag = ctx.queryParam("session_tag");
                if (sessionTag == null) {
                    sessionTag = config.getSessionTag() + "_upload_" + System.currentTimeMillis();
                }
                
                String uploadData = ctx.body();
                
                // Handle JSON wrapper format for API compatibility
                if (contentType != null && contentType.contains("application/json") && uploadData.contains("\"data\"")) {
                    try {
                        Map<String, Object> jsonBody = objectMapper.readValue(uploadData, Map.class);
                        if (jsonBody.containsKey("data")) {
                            uploadData = (String) jsonBody.get("data");
                        }
                    } catch (Exception e) {
                        // If JSON parsing fails, use raw data
                    }
                }
                
                // Fix double-escaped line endings from API clients
                if (uploadData.contains("\\\\r\\\\n")) {
                    uploadData = uploadData.replace("\\\\r\\\\n", "\r\n");
                }
                if (uploadData.contains("\\r\\n")) {
                    uploadData = uploadData.replace("\\r\\n", "\n");
                }
                
                if (uploadData.isEmpty()) {
                    ctx.status(400).json(Map.of(
                        "error", "Empty upload data",
                        "message", "Please provide HAR file content or raw HTTP logs"
                    ));
                    return;
                }
                
                int recordsImported = 0;
                List<String> errors = new ArrayList<>();
                
                // Determine upload type and parse accordingly
                // Check if it's actually HAR content (starts with { and has log property)
                if (uploadData.trim().startsWith("{") && uploadData.contains("\"log\"")) {
                    // Try to parse as HAR file
                    recordsImported = parseAndStoreHarData(uploadData, sessionTag, errors);
                } else {
                    // Parse as raw HTTP logs
                    recordsImported = parseAndStoreRawHttpLogs(uploadData, sessionTag, errors);
                }
                
                Map<String, Object> result = new HashMap<>();
                result.put("records_imported", recordsImported);
                result.put("session_tag", sessionTag);
                result.put("timestamp", System.currentTimeMillis());
                
                if (!errors.isEmpty()) {
                    result.put("errors", errors);
                    result.put("partial_success", true);
                }
                
                if (recordsImported > 0) {
                    ctx.json(result);
                } else {
                    ctx.status(400).json(Map.of(
                        "error", "No valid records found",
                        "message", "Could not parse any valid HTTP requests from the uploaded data",
                        "errors", errors
                    ));
                }
                
            } catch (Exception e) {
                logger.error("Failed to process upload", e);
                ctx.status(500).json(Map.of(
                    "error", "Upload processing failed",
                    "message", ErrorMessages.forClient(e)
                ));
            }
        });
        
        // Import existing proxy history from current Burp project
        app.post("/proxy/import-history", ctx -> {
            if (!handler.checkDatabaseAvailable(ctx)) return;
            
            try {
                String sessionTag = ctx.queryParam("session_tag");
                if (sessionTag == null) {
                    sessionTag = config.getSessionTag() + "_imported_" + System.currentTimeMillis();
                }
                
                int importedCount = databaseService.importExistingProxyHistory(api, sessionTag);
                
                Map<String, Object> result = new HashMap<>();
                result.put("operation", "import_proxy_history");
                result.put("records_imported", importedCount);
                result.put("session_tag", sessionTag);
                result.put("timestamp", System.currentTimeMillis());
                
                if (importedCount > 0) {
                    result.put("message", String.format("Successfully imported %d proxy history records", importedCount));
                    ctx.json(result);
                } else {
                    result.put("message", "No proxy history found in current project to import");
                    ctx.json(result);
                }
                
            } catch (Exception e) {
                logger.error("Failed to import proxy history", e);
                ctx.status(500).json(Map.of(
                    "error", "Import failed",
                    "message", ErrorMessages.forClient(e)
                ));
            }
        });
        
        // Tag traffic records (restored functionality)
        app.post("/proxy/tag", ctx -> {
            try {
                // Skip database check for now
                Map<String, Object> requestData = JsonBody.readObject(ctx);
                if (requestData == null) {
                    return;
                }
                Object requestIdObj = requestData.get("request_id");
                Object tagsObj = requestData.get("tags");
                
                if (requestIdObj == null) {
                    ctx.status(400).json(Map.of(
                        "error", "Missing request_id",
                        "message", "request_id is required"
                    ));
                    return;
                }
                
                long requestId = requestIdObj instanceof Number 
                    ? ((Number) requestIdObj).longValue() 
                    : Long.parseLong(requestIdObj.toString());
                
                // Handle tags as either string or array
                String tags;
                if (tagsObj instanceof List) {
                    @SuppressWarnings("unchecked")
                    List<String> tagsList = (List<String>) tagsObj;
                    tags = String.join(",", tagsList);
                } else {
                    tags = tagsObj != null ? tagsObj.toString() : "";
                }
                
                // The annotation must land on the request the client is looking at.
                // Resolve through traffic_meta.proxy_traffic_id, the exact link to
                // the public id space, not the raw id -- those counters drift (#21).
                if (handler.rejectUnknownTrafficId(ctx, requestId)) {
                    return;
                }
                if (databaseService.ensureTrafficMetaForProxyId(requestId) <= 0) {
                    ctx.status(500).json(Map.of(
                        "success", false,
                        "request_id", requestId,
                        "tags", tags,
                        "message", "Could not create traffic metadata record"
                    ));
                    return;
                }

                // Try to update database
                boolean success = databaseService.updateTrafficTags(requestId, tags);
                
                ctx.json(Map.of(
                    "success", success,
                    "request_id", requestId,
                    "tags", tags,
                    "message", success ? "Tags updated successfully" : "Failed to update tags"
                ));
                
            } catch (Exception e) {
                logger.error("Failed to update traffic tags", e);
                ctx.status(500).json(Map.of(
                    "error", "Failed to update tags",
                    "message", ErrorMessages.forClient(e)
                ));
            }
        });
        
        // Add comment to traffic record (full functionality restored)
        app.post("/proxy/comment", ctx -> {
            try {
                Map<String, Object> requestData = JsonBody.readObject(ctx);
                if (requestData == null) {
                    return;
                }
                Object requestIdObj = requestData.get("request_id");
                String comment = (String) requestData.get("comment");
                
                if (requestIdObj == null) {
                    ctx.status(400).json(Map.of(
                        "error", "Missing request_id",
                        "message", "request_id is required"
                    ));
                    return;
                }
                
                long requestId = requestIdObj instanceof Number 
                    ? ((Number) requestIdObj).longValue() 
                    : Long.parseLong(requestIdObj.toString());
                
                // Resolve through the public id link, same as /proxy/tag (#21).
                if (handler.rejectUnknownTrafficId(ctx, requestId)) {
                    return;
                }
                if (databaseService.ensureTrafficMetaForProxyId(requestId) <= 0) {
                    ctx.status(500).json(Map.of(
                        "success", false,
                        "request_id", requestId,
                        "comment", comment != null ? comment : "",
                        "message", "Could not create traffic metadata record"
                    ));
                    return;
                }

                boolean success = databaseService.updateTrafficComment(requestId, comment);
                
                ctx.json(Map.of(
                    "success", success,
                    "request_id", requestId,
                    "comment", comment != null ? comment : "",
                    "message", success ? "Comment updated successfully" : "Failed to update comment"
                ));
                
            } catch (Exception e) {
                logger.error("Failed to update traffic comment", e);
                ctx.status(500).json(Map.of(
                    "error", "Failed to update comment",
                    "message", ErrorMessages.forClient(e)
                ));
            }
        });
        
        // Get all tagged records
        app.get("/proxy/tags", ctx -> {
            try {
                String sessionTag = ctx.queryParam("session_tag");
                String sql = "SELECT tm.id, tm.proxy_traffic_id, tm.url, tm.method, tm.host, tm.tags, tm.timestamp, tm.session_tag " +
                           "FROM traffic_meta tm WHERE tm.tags IS NOT NULL AND tm.tags != '' ";

                if (sessionTag != null) {
                    sql += "AND tm.session_tag = ? ";
                }
                sql += "ORDER BY tm.timestamp DESC";

                List<Map<String, Object>> taggedRecords = new ArrayList<>();
                try (Connection conn = databaseService.leaseReadConnection();
                     PreparedStatement stmt = conn.prepareStatement(sql)) {

                    if (sessionTag != null) {
                        stmt.setString(1, sessionTag);
                    }

                    try (ResultSet rs = stmt.executeQuery()) {
                        while (rs.next()) {
                            Map<String, Object> record = new HashMap<>();
                            // `id` is the public proxy_traffic.id so it round-trips to
                            // /proxy/tag, /proxy/search and /proxy/replay; traffic_meta_id
                            // stays visible (#21).
                            long resolvedId = rs.getLong("proxy_traffic_id");
                            record.put("id", rs.wasNull() ? null : resolvedId);
                            record.put("traffic_meta_id", rs.getLong("id"));
                            record.put("url", rs.getString("url"));
                            record.put("method", rs.getString("method"));
                            record.put("host", rs.getString("host"));
                            record.put("tags", rs.getString("tags"));
                            record.put("timestamp", rs.getLong("timestamp"));
                            record.put("session_tag", rs.getString("session_tag"));
                            taggedRecords.add(record);
                        }
                    }
                }
                
                ctx.json(Map.of(
                    "tagged_records", taggedRecords,
                    "count", taggedRecords.size(),
                    "session_filter", sessionTag != null ? sessionTag : "all",
                    "timestamp", System.currentTimeMillis()
                ));
                
            } catch (Exception e) {
                logger.error("Failed to retrieve tagged records", e);
                ctx.status(500).json(Map.of(
                    "error", "Failed to retrieve tagged records",
                    "message", ErrorMessages.forClient(e)
                ));
            }
        });
        
        // Get all commented records
        app.get("/proxy/comments", ctx -> {
            try {
                String sessionTag = ctx.queryParam("session_tag");
                String sql = "SELECT tm.id, tm.proxy_traffic_id, tm.url, tm.method, tm.host, tm.comment, tm.timestamp, tm.session_tag " +
                           "FROM traffic_meta tm WHERE tm.comment IS NOT NULL AND tm.comment != '' ";

                if (sessionTag != null) {
                    sql += "AND tm.session_tag = ? ";
                }
                sql += "ORDER BY tm.timestamp DESC";

                List<Map<String, Object>> commentedRecords = new ArrayList<>();
                try (Connection conn = databaseService.leaseReadConnection();
                     PreparedStatement stmt = conn.prepareStatement(sql)) {

                    if (sessionTag != null) {
                        stmt.setString(1, sessionTag);
                    }

                    try (ResultSet rs = stmt.executeQuery()) {
                        while (rs.next()) {
                            Map<String, Object> record = new HashMap<>();
                            // Public proxy_traffic.id, matching /proxy/tags (#21).
                            long resolvedId = rs.getLong("proxy_traffic_id");
                            record.put("id", rs.wasNull() ? null : resolvedId);
                            record.put("traffic_meta_id", rs.getLong("id"));
                            record.put("url", rs.getString("url"));
                            record.put("method", rs.getString("method"));
                            record.put("host", rs.getString("host"));
                            record.put("comment", rs.getString("comment"));
                            record.put("timestamp", rs.getLong("timestamp"));
                            record.put("session_tag", rs.getString("session_tag"));
                            commentedRecords.add(record);
                        }
                    }
                }
                
                ctx.json(Map.of(
                    "commented_records", commentedRecords,
                    "count", commentedRecords.size(),
                    "session_filter", sessionTag != null ? sessionTag : "all",
                    "timestamp", System.currentTimeMillis()
                ));
                
            } catch (Exception e) {
                logger.error("Failed to retrieve commented records", e);
                ctx.status(500).json(Map.of(
                    "error", "Failed to retrieve commented records",
                    "message", ErrorMessages.forClient(e)
                ));
            }
        });
        
        // Search tagged/commented records (simpler dedicated endpoint)
        app.get("/proxy/search/metadata", ctx -> {
            try {
                String tags = ctx.queryParam("tags");
                String comment = ctx.queryParam("comment");
                String hasTagsParam = ctx.queryParam("has_tags");
                String hasCommentsParam = ctx.queryParam("has_comments");
                String sessionTag = ctx.queryParam("session_tag");
                String limitParam = ctx.queryParam("limit");
                int limit = Math.min(Integer.parseInt(limitParam != null ? limitParam : "20"), 1000);
                
                StringBuilder sql = new StringBuilder(
                    "SELECT p.id, p.timestamp, p.method, p.url, p.host, p.status_code, " +
                    "p.headers, p.body, p.response_headers, p.response_body, p.session_tag, " +
                    "tm.tags, tm.comment " +
                    "FROM proxy_traffic p " +
                    // Join on the exact link, not the raw id -- the two counters
                    // drift, so p.id = tm.id paired unrelated requests (#21).
                    "INNER JOIN traffic_meta tm ON p.id = tm.proxy_traffic_id " +
                    "WHERE 1=1 "
                );
                
                List<Object> params = new ArrayList<>();
                
                // Add filters
                if (tags != null && !tags.isEmpty()) {
                    if (tags.contains(",")) {
                        String[] tagArray = tags.split(",");
                        sql.append("AND (");
                        for (int i = 0; i < tagArray.length; i++) {
                            if (i > 0) sql.append(" OR ");
                            sql.append("tm.tags LIKE ?");
                            params.add("%" + tagArray[i].trim() + "%");
                        }
                        sql.append(") ");
                    } else {
                        sql.append("AND tm.tags LIKE ? ");
                        params.add("%" + tags + "%");
                    }
                }
                
                if ("true".equalsIgnoreCase(hasTagsParam)) {
                    sql.append("AND tm.tags IS NOT NULL AND tm.tags != '' ");
                }
                
                if ("true".equalsIgnoreCase(hasCommentsParam)) {
                    sql.append("AND tm.comment IS NOT NULL AND tm.comment != '' ");
                }
                
                if (comment != null && !comment.isEmpty()) {
                    sql.append("AND tm.comment LIKE ? ");
                    params.add("%" + comment + "%");
                }
                
                if (sessionTag != null && !sessionTag.isEmpty()) {
                    sql.append("AND p.session_tag = ? ");
                    params.add(sessionTag);
                }
                
                sql.append("ORDER BY p.timestamp DESC LIMIT ?");
                params.add(limit);
                
                List<Map<String, Object>> results = new ArrayList<>();
                try (Connection conn = databaseService.leaseReadConnection();
                     PreparedStatement stmt = conn.prepareStatement(sql.toString())) {
                    
                    for (int i = 0; i < params.size(); i++) {
                        stmt.setObject(i + 1, params.get(i));
                    }
                    
                    try (ResultSet rs = stmt.executeQuery()) {
                        while (rs.next()) {
                            Map<String, Object> record = new HashMap<>();
                            record.put("id", rs.getLong("id"));
                            record.put("timestamp", rs.getLong("timestamp"));
                            record.put("method", rs.getString("method"));
                            record.put("url", rs.getString("url"));
                            record.put("host", rs.getString("host"));
                            record.put("status_code", rs.getInt("status_code"));
                            record.put("headers", rs.getString("headers"));
                            record.put("body", rs.getString("body"));
                            record.put("response_headers", rs.getString("response_headers"));
                            record.put("response_body", rs.getString("response_body"));
                            record.put("session_tag", rs.getString("session_tag"));
                            record.put("tags", rs.getString("tags"));
                            record.put("comment", rs.getString("comment"));
                            results.add(record);
                        }
                    }
                }
                
                ctx.json(Map.of(
                    "results", results,
                    "count", results.size(),
                    "filters", Map.of(
                        "tags", tags != null ? tags : "",
                        "comment", comment != null ? comment : "",
                        "has_tags", hasTagsParam != null ? hasTagsParam : "",
                        "has_comments", hasCommentsParam != null ? hasCommentsParam : "",
                        "session_tag", sessionTag != null ? sessionTag : "",
                        "limit", limit
                    ),
                    "endpoint", "metadata_search",
                    "timestamp", System.currentTimeMillis()
                ));
                
            } catch (Exception e) {
                logger.error("Failed to search metadata", e);
                ctx.status(500).json(Map.of(
                    "error", "Failed to search tagged/commented records",
                    "message", ErrorMessages.forClient(e)
                ));
            }
        });
        
        //  Delete/purge endpoint
        app.delete("/proxy/delete", ctx -> {
            try {
                String sessionTag = ctx.queryParam("session_tag");
                String deleteAll = ctx.queryParam("all");
                String startTime = ctx.queryParam("start_time");
                String endTime = ctx.queryParam("end_time");
                
                int deletedCount = 0;
                Map<String, Object> result = new HashMap<>();
                
                if ("true".equalsIgnoreCase(deleteAll)) {
                    // Delete all records
                    deletedCount = databaseService.deleteAllTraffic();
                    result.put("operation", "delete_all");
                } else if (sessionTag != null) {
                    // Delete by session tag
                    deletedCount = databaseService.deleteTrafficBySessionTag(sessionTag);
                    result.put("operation", "delete_by_session_tag");
                    result.put("session_tag", sessionTag);
                } else if (startTime != null || endTime != null) {
                    // Delete by time range
                    deletedCount = databaseService.deleteTrafficByTimeRange(startTime, endTime);
                    result.put("operation", "delete_by_time_range");
                    result.put("start_time", startTime);
                    result.put("end_time", endTime);
                } else {
                    ctx.status(400).json(Map.of(
                        "error", "Invalid delete operation",
                        "message", "Must specify either 'all=true', 'session_tag', or time range ('start_time'/'end_time')",
                        "examples", List.of(
                            "?all=true",
                            "?session_tag=my_session",
                            "?start_time=2024-01-01T00:00:00&end_time=2024-01-02T00:00:00"
                        )
                    ));
                    return;
                }
                
                result.put("deleted_count", deletedCount);
                result.put("timestamp", System.currentTimeMillis());
                
                ctx.json(result);
                
            } catch (Exception e) {
                logger.error("Failed to delete traffic records", e);
                ctx.status(500).json(Map.of(
                    "error", "Delete operation failed",
                    "message", ErrorMessages.forClient(e)
                ));
            }
        });
        
        //  Replay matched results from a search
        app.post("/proxy/replay-matched", ctx -> {
            try {
                Map<String, Object> requestData = JsonBody.readObject(ctx);
                if (requestData == null) {
                    return;
                }
                
                // Extract search parameters or record IDs
                Map<String, String> searchParams = new HashMap<>();
                List<Long> recordIds = new ArrayList<>();
                
                if (requestData.containsKey("search_params")) {
                    Map<String, Object> searchParamsObj = (Map<String, Object>) requestData.get("search_params");
                    for (Map.Entry<String, Object> entry : searchParamsObj.entrySet()) {
                        searchParams.put(entry.getKey(), entry.getValue().toString());
                    }
                } else if (requestData.containsKey("record_ids")) {
                    List<Object> ids = (List<Object>) requestData.get("record_ids");
                    for (Object id : ids) {
                        recordIds.add(Long.valueOf(id.toString()));
                    }
                } else {
                    ctx.status(400).json(Map.of(
                        "error", "Missing replay criteria",
                        "message", "Must provide either 'search_params' or 'record_ids'",
                        "examples", Map.of(
                            "search_params", Map.of("host", "example.com", "method", "GET"),
                            "record_ids", List.of(1, 2, 3)
                        )
                    ));
                    return;
                }
                
                String sessionTag = (String) requestData.getOrDefault("session_tag", 
                    config.getSessionTag() + "_replay_" + System.currentTimeMillis());
                
                List<Map<String, Object>> results = new ArrayList<>();
                List<Map<String, Object>> errors = new ArrayList<>();
                
                // Get records to replay
                List<Map<String, Object>> recordsToReplay;
                if (!searchParams.isEmpty()) {
                    // Remove pagination for replay (get all matches)
                    searchParams.remove("limit");
                    searchParams.remove("offset");
                    recordsToReplay = databaseService.searchTraffic(searchParams);
                } else {
                    // Get specific records by ID
                    recordsToReplay = new ArrayList<>();
                    for (Long id : recordIds) {
                        Map<String, Object> record = databaseService.getTrafficById(id);
                        if (record != null) {
                            recordsToReplay.add(record);
                        }
                    }
                }
                
                // Replay each record
                for (Map<String, Object> record : recordsToReplay) {
                    try {
                        String method = (String) record.get("method");
                        String url = (String) record.get("url");
                        String headers = (String) record.get("headers");
                        String body = (String) record.get("body");
                        
                        // Create HTTP request
                        burp.api.montoya.http.message.requests.HttpRequest httpRequest = 
                            burp.api.montoya.http.message.requests.HttpRequest.httpRequestFromUrl(url)
                                .withMethod(method)
                                .withBody(body != null ? body : "");
                        
                        // Check if Burp API and HTTP service are available
                        if (api == null) {
                            logger.error("Burp API is not available for replay-matched. Skipping request.");
                            continue; // Skip this request and continue with next one
                        }
                        
                        var httpService = api.http();
                        if (httpService == null) {
                            logger.error("Burp HTTP service is not available for replay-matched. Skipping request.");
                            continue; // Skip this request and continue with next one
                        }
                        
                        // Send request
                        burp.api.montoya.http.message.HttpRequestResponse response = 
                            httpService.sendRequest(httpRequest);
                        
                        // Store the replayed request and response
                        long replayId = databaseService.storeRawTraffic(
                            method, url, (String) record.get("host"), headers, body,
                            response.response().headers().toString(), response.response().bodyToString(),
                            (int) response.response().statusCode(), sessionTag
                        );
                        
                        Map<String, Object> replayResult = new HashMap<>();
                        replayResult.put("original_id", record.get("id"));
                        replayResult.put("replay_id", replayId);
                        replayResult.put("method", method);
                        replayResult.put("url", url);
                        replayResult.put("status_code", response.response().statusCode());
                        replayResult.put("response_length", response.response().body().length());
                        
                        results.add(replayResult);
                        
                    } catch (Exception e) {
                        logger.error("Failed to replay record {}", record.get("id"), e);
                        Map<String, Object> error = new HashMap<>();
                        error.put("record_id", record.get("id"));
                        error.put("error", ErrorMessages.forClient(e));
                        errors.add(error);
                    }
                }
                
                Map<String, Object> response = new HashMap<>();
                response.put("replayed_count", results.size());
                response.put("total_requested", recordsToReplay.size());
                response.put("session_tag", sessionTag);
                response.put("results", results);
                response.put("timestamp", System.currentTimeMillis());
                
                if (!errors.isEmpty()) {
                    response.put("errors", errors);
                }
                
                ctx.json(response);
                
            } catch (Exception e) {
                logger.error("Failed to replay matched records", e);
                ctx.status(500).json(Map.of(
                    "error", "Replay operation failed",
                    "message", ErrorMessages.forClient(e)
                ));
            }
        });
        
        // Dedicated hosts endpoint for complete host list
        app.get("/proxy/hosts", ctx -> {
            try {
                if (!handler.checkDatabaseAvailable(ctx)) return;
                
                Map<String, String> searchParams = handler.extractSearchParams(ctx);
                // Force getting all hosts by setting all_hosts=true
                searchParams.put("all_hosts", "true");
                
                Map<String, Object> stats = databaseService.getTrafficStats(searchParams);
                List<Map<String, Object>> hostsList = (List<Map<String, Object>>) stats.get("by_host");
                
                // Convert list to map format for easier consumption
                Map<String, Object> hosts = new HashMap<>();
                if (hostsList != null) {
                    for (Map<String, Object> hostStat : hostsList) {
                        String host = (String) hostStat.get("host");
                        Object count = hostStat.get("count");
                        if (host != null) {
                            hosts.put(host, count);
                        }
                    }
                }
                
                Map<String, Object> response = new HashMap<>();
                response.put("hosts", hosts);
                response.put("total_hosts", hosts.size());
                response.put("filters", searchParams);
                response.put("timestamp", System.currentTimeMillis());
                
                ctx.json(response);
            } catch (Exception e) {
                logger.error("Failed to get hosts list", e);
                ctx.status(500).json(Map.of(
                    "error", "Failed to retrieve hosts",
                    "message", ErrorMessages.forClient(e)
                ));
            }
        });
        
        // Bonus Feature: Traffic statistics endpoint
        app.get("/proxy/stats", ctx -> {
            try {
                Map<String, String> searchParams = handler.extractSearchParams(ctx);
                Map<String, Object> stats = databaseService.getTrafficStats(searchParams);
                
                Map<String, Object> response = new HashMap<>();
                response.put("statistics", stats);
                response.put("filters", searchParams);
                response.put("timestamp", System.currentTimeMillis());
                
                ctx.json(response);
                
            } catch (Exception e) {
                logger.error("Failed to get traffic statistics", e);
                ctx.status(500).json(Map.of(
                    "error", "Failed to get statistics",
                    "message", ErrorMessages.forClient(e)
                ));
            }
        });
        
        // Bonus Feature: Traffic timeline endpoint
        app.get("/proxy/timeline", ctx -> {
            try {
                Map<String, String> searchParams = handler.extractSearchParams(ctx);
                String interval = ctx.queryParam("interval");
                if (interval == null) {
                    interval = "hour"; // Default to hourly grouping
                }
                
                // Validate interval parameter
                if (!interval.matches("(?i)(minute|hour|day)")) {
                    ctx.status(400).json(Map.of(
                        "error", "Invalid interval",
                        "message", "Interval must be 'minute', 'hour', or 'day'",
                        "supported_intervals", List.of("minute", "hour", "day")
                    ));
                    return;
                }
                
                List<Map<String, Object>> timeline = databaseService.getTrafficTimeline(searchParams, interval);
                
                Map<String, Object> response = new HashMap<>();
                response.put("timeline", timeline);
                response.put("interval", interval);
                response.put("filters", searchParams);
                response.put("count", timeline.size());
                response.put("timestamp", System.currentTimeMillis());
                
                ctx.json(response);
                
            } catch (Exception e) {
                logger.error("Failed to get traffic timeline", e);
                ctx.status(500).json(Map.of(
                    "error", "Failed to get timeline",
                    "message", ErrorMessages.forClient(e)
                ));
            }
        });
        
        // Bonus Feature: HAR export endpoint
        app.get("/proxy/har-export", ctx -> {
            try {
                Map<String, String> searchParams = handler.extractSearchParams(ctx);
                
                // Remove pagination for export - get all matching records
                searchParams.remove("offset");
                
                // Apply reasonable limit for HAR export to prevent memory issues
                if (!searchParams.containsKey("limit")) {
                    searchParams.put("limit", "1000"); // Default limit for HAR export
                }
                
                List<Map<String, Object>> trafficData = databaseService.getTrafficForHarExport(searchParams);
                
                // Generate HAR format
                Map<String, Object> har = generateHarFormat(trafficData);
                
                // Set headers for file download
                String filename = "proxy_traffic_" + System.currentTimeMillis() + ".har";
                ctx.header("Content-Disposition", "attachment; filename=\"" + filename + "\"");
                ctx.contentType("application/json");
                
                ctx.result(objectMapper.writeValueAsString(har));
                
            } catch (Exception e) {
                logger.error("Failed to export HAR file", e);
                ctx.status(500).json(Map.of(
                    "error", "Failed to export HAR",
                    "message", ErrorMessages.forClient(e)
                ));
            }
        });
    }

    /**
     * Parses HAR file data and stores it in the database.
     * 
     * @param harData The HAR file content
     * @param sessionTag Session tag for the imported data
     * @param errors List to collect error messages
     * @return Number of records imported
     */
    private int parseAndStoreHarData(String harData, String sessionTag, List<String> errors) {
        int recordsImported = 0;
        
        try {
            Map<String, Object> harRoot = objectMapper.readValue(harData, Map.class);
            Map<String, Object> log = (Map<String, Object>) harRoot.get("log");
            
            if (log == null) {
                errors.add("Invalid HAR format: missing 'log' element");
                return 0;
            }
            
            List<Map<String, Object>> entries = (List<Map<String, Object>>) log.get("entries");
            if (entries == null) {
                errors.add("Invalid HAR format: missing 'entries' array");
                return 0;
            }
            
            for (Map<String, Object> entry : entries) {
                try {
                    Map<String, Object> request = (Map<String, Object>) entry.get("request");
                    Map<String, Object> response = (Map<String, Object>) entry.get("response");
                    
                    if (request == null) {
                        errors.add("Skipping entry: missing request data");
                        continue;
                    }
                    
                    String method = (String) request.get("method");
                    String url = (String) request.get("url");
                    String host = handler.extractHostFromUrl(url);
                    
                    // Extract headers
                    StringBuilder requestHeaders = new StringBuilder();
                    List<Map<String, Object>> headers = (List<Map<String, Object>>) request.get("headers");
                    if (headers != null) {
                        for (Map<String, Object> header : headers) {
                            requestHeaders.append(header.get("name")).append(": ").append(header.get("value")).append("\n");
                        }
                    }
                    
                    // Extract request body
                    String requestBody = "";
                    Map<String, Object> postData = (Map<String, Object>) request.get("postData");
                    if (postData != null) {
                        requestBody = (String) postData.getOrDefault("text", "");
                    }
                    
                    // Extract response data
                    String responseHeaders = "";
                    String responseBody = "";
                    Integer statusCode = null;
                    
                    if (response != null) {
                        statusCode = (Integer) response.get("status");
                        
                        List<Map<String, Object>> respHeaders = (List<Map<String, Object>>) response.get("headers");
                        if (respHeaders != null) {
                            StringBuilder respHeadersBuilder = new StringBuilder();
                            for (Map<String, Object> header : respHeaders) {
                                respHeadersBuilder.append(header.get("name")).append(": ").append(header.get("value")).append("\n");
                            }
                            responseHeaders = respHeadersBuilder.toString();
                        }
                        
                        Map<String, Object> content = (Map<String, Object>) response.get("content");
                        if (content != null) {
                            responseBody = (String) content.getOrDefault("text", "");
                        }
                    }
                    
                    // Store in database
                    long recordId = databaseService.storeRawTraffic(
                        method, url, host, requestHeaders.toString(), requestBody,
                        responseHeaders, responseBody, statusCode, sessionTag
                    );
                    
                    if (recordId > 0) {
                        recordsImported++;
                    }
                    
                } catch (Exception e) {
                    errors.add("Failed to process HAR entry: " + ErrorMessages.forClient(e));
                }
            }
            
        } catch (Exception e) {
            errors.add("Failed to parse HAR data: " + ErrorMessages.forClient(e));
        }
        
        return recordsImported;
    }

    /**
     * Parses raw HTTP logs and stores them in the database.
     * 
     * @param logData The raw HTTP log content
     * @param sessionTag Session tag for the imported data
     * @param errors List to collect error messages
     * @return Number of records imported
     */
    private int parseAndStoreRawHttpLogs(String logData, String sessionTag, List<String> errors) {
        int recordsImported = 0;
        
        try {
            String[] lines = logData.split("\n");
            StringBuilder currentRequest = new StringBuilder();
            boolean inRequest = false;
            
            for (String line : lines) {
                line = line.trim();
                
                // Check for start of HTTP request
                if (line.matches("^(GET|POST|PUT|DELETE|HEAD|OPTIONS|PATCH)\\s+.+\\s+HTTP/\\d\\.\\d$")) {
                    // Process previous request if exists
                    if (inRequest && currentRequest.length() > 0) {
                        try {
                            parseAndStoreHttpRequest(currentRequest.toString(), sessionTag);
                            recordsImported++;
                        } catch (Exception e) {
                            errors.add("Failed to parse HTTP request: " + ErrorMessages.forClient(e));
                        }
                    }
                    
                    // Start new request
                    currentRequest.setLength(0);
                    currentRequest.append(line).append("\n");
                    inRequest = true;
                } else if (inRequest) {
                    currentRequest.append(line).append("\n");
                    
                    // Check for end of request (empty line after headers)
                    if (line.isEmpty()) {
                        // Continue to collect body if present
                    }
                }
            }
            
            // Process final request
            if (inRequest && currentRequest.length() > 0) {
                try {
                    parseAndStoreHttpRequest(currentRequest.toString(), sessionTag);
                    recordsImported++;
                } catch (Exception e) {
                    errors.add("Failed to parse final HTTP request: " + ErrorMessages.forClient(e));
                }
            }
            
        } catch (Exception e) {
            errors.add("Failed to parse raw HTTP logs: " + ErrorMessages.forClient(e));
        }
        
        return recordsImported;
    }

    /**
     * Parses a single HTTP request string and stores it in the database.
     * 
     * @param requestString The raw HTTP request string
     * @param sessionTag Session tag for the imported data
     */
    private void parseAndStoreHttpRequest(String requestString, String sessionTag) {
        String[] lines = requestString.split("\n");
        if (lines.length == 0) {
            return;
        }
        
        // Parse request line
        String[] requestLine = lines[0].split("\\s+");
        if (requestLine.length < 3) {
            throw new IllegalArgumentException("Invalid HTTP request line: " + lines[0]);
        }
        
        String method = requestLine[0];
        String path = requestLine[1];
        String url = path; // Default to path if no host header found
        String host = "unknown";
        
        // Parse headers and build URL
        StringBuilder headers = new StringBuilder();
        StringBuilder body = new StringBuilder();
        boolean inBody = false;
        
        for (int i = 1; i < lines.length; i++) {
            String line = lines[i].trim();
            
            if (line.isEmpty()) {
                inBody = true;
                continue;
            }
            
            if (inBody) {
                body.append(line).append("\n");
            } else {
                headers.append(line).append("\n");
                
                // Extract host header
                if (line.toLowerCase().startsWith("host:")) {
                    host = line.substring(5).trim();
                    url = "http://" + host + path; // Assume HTTP for simplicity
                }
            }
        }
        
        // Store in database
        databaseService.storeRawTraffic(
            method, url, host, headers.toString(), body.toString(),
            "", "", null, sessionTag
        );
    }

    /**
     * Converts a list of traffic records to CSV format.
     * 
     * @param results List of traffic records
     * @return CSV string
     */
    private String convertToCsv(List<Map<String, Object>> results) {
        StringBuilder csv = new StringBuilder();
        
        // CSV headers
        csv.append("id,timestamp,method,url,host,status_code,session_tag\n");
        
        // CSV data rows
        for (Map<String, Object> record : results) {
            csv.append(escapeCsvValue(record.get("id")))
               .append(",")
               .append(escapeCsvValue(record.get("timestamp")))
               .append(",")
               .append(escapeCsvValue(record.get("method")))
               .append(",")
               .append(escapeCsvValue(record.get("url")))
               .append(",")
               .append(escapeCsvValue(record.get("host")))
               .append(",")
               .append(escapeCsvValue(record.get("status_code")))
               .append(",")
               .append(escapeCsvValue(record.get("session_tag")))
               .append("\n");
        }
        
        return csv.toString();
    }

    /**
     * Escapes a value for CSV format.
     * 
     * @param value The value to escape
     * @return Escaped CSV value
     */
    private String escapeCsvValue(Object value) {
        if (value == null) {
            return "";
        }
        
        String str = value.toString();
        
        // If the value contains comma, quotes, or newlines, wrap in quotes and escape internal quotes
        if (str.contains(",") || str.contains("\"") || str.contains("\n") || str.contains("\r")) {
            str = "\"" + str.replace("\"", "\"\"") + "\"";
        }
        
        return str;
    }

    /**
     * Generates HAR (HTTP Archive) format from traffic data.
     *
     * @param trafficData List of traffic records
     * @return HAR format map
     */
    private Map<String, Object> generateHarFormat(List<Map<String, Object>> trafficData) {
        Map<String, Object> har = new HashMap<>();
        
        // HAR version
        har.put("version", "1.2");
        
        // Creator info
        Map<String, Object> creator = new HashMap<>();
        creator.put("name", "burp2api");
        creator.put("version", "1.0.0");
        creator.put("comment", "Generated by burp2api - Burp Suite REST API Extension");
        
        // Browser info (optional)
        Map<String, Object> browser = new HashMap<>();
        browser.put("name", "Burp Suite Professional");
        browser.put("version", "2024.x");
        
        // Pages array (we'll use a single page)
        List<Map<String, Object>> pages = new ArrayList<>();
        Map<String, Object> page = new HashMap<>();
        page.put("startedDateTime", new java.util.Date().toInstant().toString());
        page.put("id", "page_1");
        page.put("title", "Burp Proxy Traffic");
        page.put("pageTimings", Map.of("onContentLoad", -1, "onLoad", -1));
        pages.add(page);
        
        // Entries array
        List<Map<String, Object>> entries = new ArrayList<>();
        
        for (Map<String, Object> record : trafficData) {
            try {
                Map<String, Object> entry = new HashMap<>();
                
                // Basic timing info
                String startedDateTime = record.get("timestamp") != null ? 
                    record.get("timestamp").toString() : new java.util.Date().toInstant().toString();
                entry.put("startedDateTime", startedDateTime);
                entry.put("time", 0); // Unknown timing
                
                // Request object
                Map<String, Object> request = new HashMap<>();
                request.put("method", record.getOrDefault("method", "GET"));
                request.put("url", record.getOrDefault("url", ""));
                request.put("httpVersion", "HTTP/1.1");
                
                // Parse headers
                List<Map<String, Object>> requestHeaders = parseHeadersForHar(
                    (String) record.getOrDefault("headers", "")
                );
                request.put("headers", requestHeaders);
                
                // Query string parameters (empty for now)
                request.put("queryString", new ArrayList<>());
                
                // Post data
                String body = (String) record.getOrDefault("body", "");
                if (!body.isEmpty()) {
                    Map<String, Object> postData = new HashMap<>();
                    postData.put("mimeType", "application/x-www-form-urlencoded");
                    postData.put("text", body);
                    if (StoredText.isCapped(body, config.getMaxStoredContentChars())) {
                        postData.put("comment", harTruncationNotice("request"));
                    }
                    request.put("postData", postData);
                }
                
                request.put("headersSize", -1);
                request.put("bodySize", body.length());
                
                entry.put("request", request);
                
                // Response object
                Map<String, Object> response = new HashMap<>();
                response.put("status", record.getOrDefault("status_code", 0));
                response.put("statusText", getStatusText((Integer) record.getOrDefault("status_code", 0)));
                response.put("httpVersion", "HTTP/1.1");
                
                // Parse response headers
                List<Map<String, Object>> responseHeaders = parseHeadersForHar(
                    (String) record.getOrDefault("response_headers", "")
                );
                response.put("headers", responseHeaders);
                
                // Response content. A binary/non-UTF-8 body is emitted Base64 with
                // the HAR-standard content.encoding marker so the archive stays
                // valid JSON and byte-accurate; UTF-8 text passes through verbatim.
                String responseBody = (String) record.getOrDefault("response_body", "");
                Map<String, Object> content = new HashMap<>();
                content.put("size", responseBody.length());
                content.put("mimeType", extractMimeType(responseHeaders));
                BodyCodec.EncodedBody encodedContent = BodyCodec.encodeStoredString(responseBody);
                content.put("text", encodedContent.body());
                if (encodedContent.isBase64()) {
                    content.put("encoding", "base64");
                }
                if (StoredText.isCapped(responseBody, config.getMaxStoredContentChars())) {
                    content.put("comment", harTruncationNotice("response"));
                }
                response.put("content", content);
                
                response.put("redirectURL", "");
                response.put("headersSize", -1);
                response.put("bodySize", responseBody.length());
                
                entry.put("response", response);
                
                // Cache and timings (minimal)
                entry.put("cache", Map.of());
                entry.put("timings", Map.of(
                    "blocked", -1,
                    "dns", -1,
                    "connect", -1,
                    "send", -1,
                    "wait", -1,
                    "receive", -1,
                    "ssl", -1
                ));
                
                // Page reference
                entry.put("pageref", "page_1");
                
                entries.add(entry);
                
            } catch (Exception e) {
                logger.warn("Failed to convert record to HAR entry: {}", e.getMessage());
            }
        }
        
        // Build final HAR structure
        Map<String, Object> log = new HashMap<>();
        log.put("version", "1.2");
        log.put("creator", creator);
        log.put("browser", browser);
        log.put("pages", pages);
        log.put("entries", entries);
        log.put("comment", "Exported from burp2api - Burp Suite REST API Extension");
        
        Map<String, Object> harRoot = new HashMap<>();
        harRoot.put("log", log);
        
        return harRoot;
    }

    /**
     * Adapts a stored header blob to the HAR header array shape. Parsing is
     * delegated to {@link HeaderList} — the single parser for stored headers —
     * so HAR export sees the same headers as {@code /proxy/search}. Splitting
     * the blob here on line breaks used to collapse a legacy
     * {@code List.toString()} blob into one bogus header (#20).
     */
    private List<Map<String, Object>> parseHeadersForHar(String headersString) {
        List<Map<String, Object>> headers = new ArrayList<>();
        for (Map<String, String> header : HeaderList.fromStoredString(headersString)) {
            headers.add(new HashMap<>(header));
        }
        return headers;
    }

    /**
     * Extracts MIME type from response headers.
     */
    private String extractMimeType(List<Map<String, Object>> headers) {
        for (Map<String, Object> header : headers) {
            String name = (String) header.get("name");
            if ("Content-Type".equalsIgnoreCase(name)) {
                String value = (String) header.get("value");
                if (value != null) {
                    // Extract just the MIME type part before any semicolon
                    int semicolon = value.indexOf(";");
                    return semicolon > 0 ? value.substring(0, semicolon).trim() : value.trim();
                }
            }
        }
        return "text/plain"; // Default MIME type
    }

    /**
     * Gets HTTP status text for a given status code.
     */
    private String getStatusText(int statusCode) {
        switch (statusCode) {
            case 200: return "OK";
            case 201: return "Created";
            case 204: return "No Content";
            case 301: return "Moved Permanently";
            case 302: return "Found";
            case 304: return "Not Modified";
            case 400: return "Bad Request";
            case 401: return "Unauthorized";
            case 403: return "Forbidden";
            case 404: return "Not Found";
            case 405: return "Method Not Allowed";
            case 500: return "Internal Server Error";
            case 502: return "Bad Gateway";
            case 503: return "Service Unavailable";
            default: return "Unknown";
        }
    }

    /**
     * A HAR {@code comment} marking that a stored body reached the storage cap
     * and is a prefix, not the whole captured content. HAR is a citable
     * evidence artifact, so a capped body must say so rather than read as
     * complete (#23). The cap is reported so the reader knows how to recover the
     * full body ({@code BURP2API_MAX_STORED_CONTENT_CHARS}).
     */
    private String harTruncationNotice(String kind) {
        return "[TRUNCATED: " + kind + " body capped at " + config.getMaxStoredContentChars()
            + " characters - full body not captured; raise BURP2API_MAX_STORED_CONTENT_CHARS]";
    }
}
