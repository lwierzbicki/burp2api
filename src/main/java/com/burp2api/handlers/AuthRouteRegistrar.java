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
 * Cookie-jar and token-injection routes under /auth.
 * Extracted verbatim from {@link RouteHandler}; shared helpers are reached through it.
 */
class AuthRouteRegistrar {
    private static final Logger logger = LoggerFactory.getLogger(AuthRouteRegistrar.class);

    private final RouteHandler handler;
    private final MontoyaApi api;
    private final DatabaseService databaseService;
    private final ApiConfig config;
    private final com.burp2api.utils.SessionCookieJar cookieJar;

    AuthRouteRegistrar(RouteHandler handler) {
        this.handler = handler;
        this.api = handler.api;
        this.databaseService = handler.databaseService;
        this.config = handler.config;
        this.cookieJar = handler.cookieJar;
    }

    /**
     * Registers authentication and session management routes.
     */
    void registerAuthRoutes(Javalin app) {
        //  Get current cookies from Burp Cookie Jar
        app.get("/auth/cookies", ctx -> {
            try {
                // When a host is supplied, reconstruct the live session cookies for
                // that host from captured proxy traffic. The Montoya CookieJar API
                // cannot enumerate existing cookies, but the browser's authenticated
                // session is visible in the Cookie request header of proxied traffic.
                String host = ctx.queryParam("host");
                if (host != null && !host.isBlank()) {
                    handleLiveCookiesForHost(ctx, host.trim());
                    return;
                }

                // Note: Burp Montoya API doesn't expose individual Cookie objects for retrieval
                // We can only manage cookies through setCookie and track them in our database

                // Get cookie configurations from database (cookies we've added)
                Map<String, String> searchParams = new HashMap<>();
                searchParams.put("method", "COOKIE_INJECTION");
                
                String sessionTag = ctx.queryParam("session_tag");
                if (sessionTag != null) {
                    searchParams.put("session_tag", sessionTag);
                }
                
                List<Map<String, Object>> cookieRecords = databaseService.searchTraffic(searchParams);
                
                // Extract cookie information from database records
                List<Map<String, Object>> cookiesJson = new ArrayList<>();
                for (Map<String, Object> record : cookieRecords) {
                    Map<String, Object> cookieData = new HashMap<>();
                    
                    // Parse headers for cookie details
                    String headers = (String) record.get("headers");
                    if (headers != null) {
                        for (String line : headers.split("\n")) {
                            if (line.startsWith("Cookie-Name: ")) {
                                cookieData.put("name", line.substring(13));
                            } else if (line.startsWith("Cookie-Value: ")) {
                                cookieData.put("value", line.substring(14));
                            } else if (line.startsWith("Cookie-Domain: ")) {
                                cookieData.put("domain", line.substring(15));
                            } else if (line.startsWith("Cookie-Path: ")) {
                                cookieData.put("path", line.substring(13));
                            }
                        }
                    }
                    
                    cookieData.put("injection_id", record.get("id"));
                    cookieData.put("session_tag", record.get("session_tag"));
                    cookieData.put("timestamp", record.get("timestamp"));
                    cookiesJson.add(cookieData);
                }
                
                Map<String, Object> response = new HashMap<>();
                response.put("message", "Cookie retrieval limited by Burp API - showing cookies injected via this API");
                response.put("api_limitation", "Burp Montoya API doesn't expose methods to retrieve existing cookies from Cookie Jar");
                response.put("injected_cookies", cookiesJson);
                response.put("count", cookiesJson.size());
                response.put("timestamp", System.currentTimeMillis());
                response.put("note", "Only cookies added through this REST API are tracked and displayed");
                
                
                ctx.json(response);
                
            } catch (Exception e) {
                logger.error("Failed to retrieve cookies from cookie jar", e);
                ctx.status(500).json(Map.of(
                    "error", "Failed to retrieve cookies",
                    "message", ErrorMessages.forClient(e)
                ));
            }
        });
        
        //  Add/inject cookies into Burp Cookie Jar
        app.post("/auth/cookies", ctx -> {
            try {
                Map<String, Object> requestData = JsonBody.readObject(ctx);
                if (requestData == null) {
                    return;
                }
                // Check if Burp API and HTTP service are available
                if (api == null || api.http() == null) {
                    ctx.status(503).json(Map.of(
                        "error", "Service Unavailable", 
                        "message", "Burp HTTP service is not available for cookie operations."
                    ));
                    return;
                }
                
                burp.api.montoya.http.sessions.CookieJar cookieJar = api.http().cookieJar();
                
                List<String> addedCookies = new ArrayList<>();
                List<String> errors = new ArrayList<>();
                
                // Handle single cookie or array of cookies
                List<Map<String, Object>> cookiesToAdd = new ArrayList<>();
                if (requestData.containsKey("cookie")) {
                    // Single cookie
                    cookiesToAdd.add((Map<String, Object>) requestData.get("cookie"));
                } else if (requestData.containsKey("cookies")) {
                    // Array of cookies
                    List<Object> cookies = (List<Object>) requestData.get("cookies");
                    for (Object cookie : cookies) {
                        cookiesToAdd.add((Map<String, Object>) cookie);
                    }
                } else {
                    ctx.status(400).json(Map.of(
                        "error", "Missing cookie data",
                        "message", "Must provide either 'cookie' or 'cookies' parameter",
                        "examples", Map.of(
                            "single_cookie", Map.of("cookie", Map.of(
                                "name", "session_id",
                                "value", "abc123",
                                "domain", "example.com",
                                "path", "/"
                            )),
                            "multiple_cookies", Map.of("cookies", List.of(
                                Map.of("name", "auth_token", "value", "xyz789", "domain", "example.com"),
                                Map.of("name", "preference", "value", "dark_mode", "domain", "example.com")
                            ))
                        )
                    ));
                    return;
                }
                
                String sessionTag = (String) requestData.getOrDefault("session_tag", config.getSessionTag() + "_cookie_injection");
                
                // Add each cookie to the jar
                for (Map<String, Object> cookieData : cookiesToAdd) {
                    try {
                        String name = (String) cookieData.get("name");
                        String value = (String) cookieData.get("value");
                        String domain = (String) cookieData.getOrDefault("domain", "");
                        String path = (String) cookieData.getOrDefault("path", "/");
                        
                        if (name == null || value == null) {
                            errors.add("Cookie missing required 'name' or 'value' field");
                            continue;
                        }
                        
                        // Parse expiration if provided
                        java.time.ZonedDateTime expiration = null;
                        if (cookieData.containsKey("expiration")) {
                            try {
                                String expirationStr = (String) cookieData.get("expiration");
                                if (expirationStr != null && !expirationStr.isEmpty()) {
                                    expiration = java.time.ZonedDateTime.parse(expirationStr);
                                }
                            } catch (Exception e) {
                                errors.add("Failed to parse expiration for cookie '" + name + "': " + ErrorMessages.forClient(e));
                            }
                        }
                        
                        // Add cookie to Burp's cookie jar
                        cookieJar.setCookie(name, value, path, domain, expiration);
                        addedCookies.add(name + "=" + value + " (domain: " + domain + ", path: " + path + ")");
                        
                        // Store cookie injection in database for tracking
                        databaseService.storeRawTraffic(
                            "COOKIE_INJECTION", domain + path, domain,
                            "Cookie-Name: " + name + "\nCookie-Value: " + value + "\nCookie-Domain: " + domain + "\nCookie-Path: " + path,
                            "", "", "", null, sessionTag
                        );
                        
                        logger.info("Added cookie to jar: {} for domain: {}", name, domain);
                        
                    } catch (Exception e) {
                        logger.error("Failed to add cookie", e);
                        errors.add("Failed to add cookie: " + ErrorMessages.forClient(e));
                    }
                }
                
                Map<String, Object> response = new HashMap<>();
                response.put("added_count", addedCookies.size());
                response.put("added_cookies", addedCookies);
                response.put("session_tag", sessionTag);
                response.put("timestamp", System.currentTimeMillis());
                
                if (!errors.isEmpty()) {
                    response.put("errors", errors);
                    response.put("partial_success", true);
                }
                
                if (addedCookies.isEmpty()) {
                    ctx.status(400).json(response);
                } else {
                    ctx.json(response);
                }
                
            } catch (Exception e) {
                logger.error("Failed to inject cookies", e);
                ctx.status(500).json(Map.of(
                    "error", "Failed to inject cookies",
                    "message", ErrorMessages.forClient(e)
                ));
            }
        });
        
        //  Configure token injection headers
        app.post("/auth/tokens", ctx -> {
            try {
                Map<String, Object> requestData = JsonBody.readObject(ctx);
                if (requestData == null) {
                    return;
                }
                
                // Handle both formats: direct fields or headers object
                String headerName = (String) requestData.get("header_name");
                String tokenValue = (String) requestData.get("token_value");
                String tokenFormat = (String) requestData.getOrDefault("format", "bearer");
                
                // Alternative format: headers object 
                if (headerName == null && requestData.containsKey("headers")) {
                    @SuppressWarnings("unchecked")
                    Map<String, String> headers = (Map<String, String>) requestData.get("headers");
                    if (headers != null && !headers.isEmpty()) {
                        Map.Entry<String, String> firstHeader = headers.entrySet().iterator().next();
                        headerName = firstHeader.getKey();
                        tokenValue = firstHeader.getValue();
                    }
                }
                
                if (headerName == null || tokenValue == null) {
                    ctx.status(400).json(Map.of(
                        "error", "Missing required fields",
                        "message", "Both 'header_name' and 'token_value' are required",
                        "required_fields", List.of("header_name", "token_value"),
                        "examples", Map.of(
                            "bearer_token", Map.of(
                                "header_name", "Authorization",
                                "token_value", "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9...",
                                "format", "bearer"
                            ),
                            "custom_token", Map.of(
                                "header_name", "X-API-Key",
                                "token_value", "abc123xyz789",
                                "format", "custom"
                            )
                        )
                    ));
                    return;
                }
                
                // Format the token value based on the specified format
                String formattedTokenValue;
                switch (tokenFormat.toLowerCase()) {
                    case "bearer":
                        formattedTokenValue = tokenValue.startsWith("Bearer ") ? tokenValue : "Bearer " + tokenValue;
                        break;
                    case "jwt":
                        formattedTokenValue = tokenValue.startsWith("Bearer ") ? tokenValue : "Bearer " + tokenValue;
                        break;
                    case "basic":
                        formattedTokenValue = tokenValue.startsWith("Basic ") ? tokenValue : "Basic " + tokenValue;
                        break;
                    case "custom":
                        formattedTokenValue = tokenValue;
                        break;
                    default:
                        formattedTokenValue = tokenValue;
                        break;
                }
                
                String sessionTag = (String) requestData.getOrDefault("session_tag", config.getSessionTag() + "_token_config");
                boolean persistent = Boolean.parseBoolean((String) requestData.getOrDefault("persistent", "false"));
                
                // Store token configuration in database for future use
                long tokenConfigId = databaseService.storeRawTraffic(
                    "TOKEN_CONFIG", headerName, "token_configuration",
                    "Token-Header: " + headerName + "\nToken-Format: " + tokenFormat + "\nPersistent: " + persistent,
                    formattedTokenValue, "", "", null, sessionTag
                );
                
                Map<String, Object> response = new HashMap<>();
                response.put("token_configured", true);
                response.put("config_id", tokenConfigId);
                response.put("header_name", headerName);
                response.put("token_format", tokenFormat);
                response.put("formatted_value_preview", formattedTokenValue.length() > 50 ? 
                    formattedTokenValue.substring(0, 50) + "..." : formattedTokenValue);
                response.put("persistent", persistent);
                response.put("session_tag", sessionTag);
                response.put("timestamp", System.currentTimeMillis());
                response.put("message", "Token configuration stored. Use this token data in request replay and scanning operations.");
                response.put("usage_note", "The token configuration is stored in the database and can be referenced by session_tag for programmatic use in future requests.");
                
                ctx.json(response);
                
                logger.info("Token configuration stored: {} format for header: {}", tokenFormat, headerName);
                
            } catch (Exception e) {
                logger.error("Failed to configure token injection", e);
                ctx.status(500).json(Map.of(
                    "error", "Failed to configure token injection",
                    "message", ErrorMessages.forClient(e)
                ));
            }
        });
        
        //  Get token configurations
        app.get("/auth/tokens", ctx -> {
            try {
                // Search for token configurations in database
                Map<String, String> searchParams = new HashMap<>();
                searchParams.put("method", "TOKEN_CONFIG");
                
                String sessionTag = ctx.queryParam("session_tag");
                if (sessionTag != null) {
                    searchParams.put("session_tag", sessionTag);
                }
                
                List<Map<String, Object>> tokenConfigs = databaseService.searchTraffic(searchParams);
                
                // Extract token configuration details
                List<Map<String, Object>> formattedConfigs = new ArrayList<>();
                for (Map<String, Object> config : tokenConfigs) {
                    Map<String, Object> tokenData = new HashMap<>();
                    tokenData.put("config_id", config.get("id"));
                    tokenData.put("header_name", config.get("url")); // stored in url field
                    tokenData.put("session_tag", config.get("session_tag"));
                    tokenData.put("timestamp", config.get("timestamp"));
                    
                    // Parse headers for token details
                    String headers = (String) config.get("headers");
                    if (headers != null) {
                        for (String line : headers.split("\n")) {
                            if (line.startsWith("Token-Format: ")) {
                                tokenData.put("token_format", line.substring(14));
                            } else if (line.startsWith("Persistent: ")) {
                                tokenData.put("persistent", Boolean.parseBoolean(line.substring(12)));
                            }
                        }
                    }
                    
                    // Add preview of token value (truncated for security)
                    String tokenValue = (String) config.get("body");
                    if (tokenValue != null && tokenValue.length() > 0) {
                        tokenData.put("token_preview", tokenValue.length() > 50 ? 
                            tokenValue.substring(0, 50) + "..." : tokenValue);
                    }
                    
                    formattedConfigs.add(tokenData);
                }
                
                Map<String, Object> response = new HashMap<>();
                response.put("token_configurations", formattedConfigs);
                response.put("count", formattedConfigs.size());
                response.put("timestamp", System.currentTimeMillis());
                
                ctx.json(response);
                
            } catch (Exception e) {
                logger.error("Failed to retrieve token configurations", e);
                ctx.status(500).json(Map.of(
                    "error", "Failed to retrieve token configurations",
                    "message", ErrorMessages.forClient(e)
                ));
            }
        });
    }

    private void handleLiveCookiesForHost(Context ctx, String host) {
        RouteHandler.ReconstructedCookies reconstructed = handler.reconstructCookiesForHost(host);
        com.burp2api.utils.CookieReconstructor.Result result = reconstructed.result();

        List<Map<String, Object>> cookiesJson = new ArrayList<>();
        for (com.burp2api.utils.CookieReconstructor.Cookie cookie : result.cookies()) {
            Map<String, Object> cookieData = new HashMap<>();
            cookieData.put("name", cookie.name());
            cookieData.put("value", cookie.value());
            cookieData.put("domain", cookie.domain());
            cookieData.put("path", cookie.path());
            cookieData.put("secure", cookie.secure());
            cookieData.put("http_only", cookie.httpOnly());
            cookieData.put("source", cookie.source());
            cookiesJson.add(cookieData);
        }

        Map<String, Object> response = new HashMap<>();
        response.put("host", host);
        response.put("source", "reconstructed_from_proxy_traffic");
        response.put("cookies", cookiesJson);
        response.put("cookie_header", result.cookieHeader());
        response.put("count", cookiesJson.size());
        response.put("exchanges_examined", reconstructed.exchangesExamined());
        response.put("note", "Live session cookies reconstructed from captured proxy traffic "
            + "(Cookie request headers and Set-Cookie responses). Browse the target through "
            + "the Burp proxy to populate this view.");
        response.put("timestamp", System.currentTimeMillis());

        ctx.json(response);
    }
}
