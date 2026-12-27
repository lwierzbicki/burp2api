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
 * API documentation routes (OpenAPI, Swagger UI, Postman, examples) plus the response-analysis and intercept-rule routes registered alongside them.
 * Extracted verbatim from {@link RouteHandler}; shared helpers are reached through it.
 */
class DocumentationRouteRegistrar {
    private static final Logger logger = LoggerFactory.getLogger(DocumentationRouteRegistrar.class);

    private final RouteHandler handler;
    private final MontoyaApi api;
    private final DatabaseService databaseService;
    private final ApiConfig config;

    DocumentationRouteRegistrar(RouteHandler handler) {
        this.handler = handler;
        this.api = handler.api;
        this.databaseService = handler.databaseService;
        this.config = handler.config;
    }

    /**
     * Registers documentation routes for Phase 8.
     */
    void registerDocumentationRoutes(Javalin app) {
        //  OpenAPI 3.0 specification endpoint
        app.get("/openapi", ctx -> {
            Map<String, Object> openApiSpec = generateOpenApiSpec();
            ctx.json(openApiSpec);
        });
        
        //  Swagger UI endpoint
        app.get("/docs", ctx -> {
            String swaggerHtml = generateSwaggerUI();
            ctx.contentType("text/html").result(swaggerHtml);
        });
        
        //  Static assets for Swagger UI (if needed)
        app.get("/docs/swagger-ui.css", ctx -> {
            ctx.contentType("text/css")
               .result("/* Basic Swagger UI styling */\\nbody { font-family: sans-serif; margin: 20px; }\\n.swagger-ui { max-width: 1200px; margin: 0 auto; }");
        });
        
        //  Postman collection export
        app.get("/postman", ctx -> {
            Map<String, Object> postmanCollection = generatePostmanCollection();
            ctx.contentType("application/json")
               .header("Content-Disposition", "attachment; filename=\"burp-rest-api.postman_collection.json\"")
               .json(postmanCollection);
        });
        
        // Advanced Response Analysis Endpoints
        app.post("/proxy/analyze/compare", ctx -> {
            try {
                Map<String, Object> requestData = JsonBody.readObject(ctx);
                if (requestData == null) {
                    return;
                }
                
                if (!requestData.containsKey("request_ids")) {
                    ctx.status(400).json(Map.of(
                        "error", "Missing required field 'request_ids'",
                        "message", "Array of request IDs is required for comparison"
                    ));
                    return;
                }
                
                List<Number> requestIdNumbers = (List<Number>) requestData.get("request_ids");
                List<Long> requestIds = requestIdNumbers.stream()
                    .map(Number::longValue)
                    .collect(java.util.stream.Collectors.toList());
                
                if (requestIds.size() < 2) {
                    ctx.status(400).json(Map.of(
                        "error", "At least 2 request IDs required for comparison"
                    ));
                    return;
                }
                
                // Create response analysis service
                com.burp2api.services.ResponseAnalysisService analysisService = 
                    new com.burp2api.services.ResponseAnalysisService(api, databaseService);
                
                Map<String, Object> result = analysisService.analyzeResponseVariations(requestIds);
                ctx.json(result);
                
            } catch (Exception e) {
                logger.error("Response comparison analysis failed", e);
                ctx.status(500).json(Map.of(
                    "error", "Analysis failed",
                    "message", ErrorMessages.forClient(e)
                ));
            }
        });
        
        app.post("/proxy/analyze/keywords", ctx -> {
            try {
                Map<String, Object> requestData = JsonBody.readObject(ctx);
                if (requestData == null) {
                    return;
                }
                
                if (!requestData.containsKey("request_ids") || !requestData.containsKey("keywords")) {
                    ctx.status(400).json(Map.of(
                        "error", "Missing required fields",
                        "message", "Both 'request_ids' and 'keywords' are required",
                        "required_fields", List.of("request_ids", "keywords")
                    ));
                    return;
                }
                
                List<Number> requestIdNumbers = (List<Number>) requestData.get("request_ids");
                List<Long> requestIds = requestIdNumbers.stream()
                    .map(Number::longValue)
                    .collect(java.util.stream.Collectors.toList());
                    
                List<String> keywords = (List<String>) requestData.get("keywords");
                boolean caseSensitive = (Boolean) requestData.getOrDefault("case_sensitive", false);
                
                // Create response analysis service
                com.burp2api.services.ResponseAnalysisService analysisService = 
                    new com.burp2api.services.ResponseAnalysisService(api, databaseService);
                
                Map<String, Object> result = analysisService.analyzeResponseKeywords(requestIds, keywords, caseSensitive);
                ctx.json(result);
                
            } catch (Exception e) {
                logger.error("Keyword analysis failed", e);
                ctx.status(500).json(Map.of(
                    "error", "Analysis failed", 
                    "message", ErrorMessages.forClient(e)
                ));
            }
        });
        
        // Real-time Proxy Interception Endpoints (2025.8+)
        app.post("/proxy/intercept/rules", ctx -> {
            try {
                Map<String, Object> ruleData = JsonBody.readObject(ctx);
                if (ruleData == null) {
                    return;
                }
                
                if (!ruleData.containsKey("name") || !ruleData.containsKey("type") || 
                    !ruleData.containsKey("condition") || !ruleData.containsKey("action")) {
                    ctx.status(400).json(Map.of(
                        "error", "Missing required fields",
                        "message", "Fields 'name', 'type', 'condition', and 'action' are required",
                        "required_fields", List.of("name", "type", "condition", "action")
                    ));
                    return;
                }
                
                String name = (String) ruleData.get("name");
                String typeStr = (String) ruleData.get("type");
                
                // Handle condition - can be string or object
                Map<String, Object> conditions = new HashMap<>();
                Object conditionData = ruleData.get("condition");
                if (conditionData instanceof String) {
                    conditions.put("type", conditionData);
                } else if (conditionData instanceof Map) {
                    conditions = (Map<String, Object>) conditionData;
                } else {
                    ctx.status(400).json(Map.of(
                        "error", "Invalid condition format",
                        "message", "Condition must be a string or object"
                    ));
                    return;
                }
                
                // Handle action - can be string or object  
                Map<String, Object> actions = new HashMap<>();
                Object actionData = ruleData.get("action");
                if (actionData instanceof String) {
                    actions.put("type", actionData);
                } else if (actionData instanceof Map) {
                    actions = (Map<String, Object>) actionData;
                } else {
                    ctx.status(400).json(Map.of(
                        "error", "Invalid action format",
                        "message", "Action must be a string or object"
                    ));
                    return;
                }
                
                // Create interception service if not exists
                if (handler.proxyInterceptionService == null) {
                    handler.proxyInterceptionService = new com.burp2api.services.ProxyInterceptionService(api);
                }
                
                com.burp2api.services.ProxyInterceptionService.RuleType ruleType;
                try {
                    ruleType = com.burp2api.services.ProxyInterceptionService.RuleType.valueOf(typeStr.toUpperCase());
                } catch (IllegalArgumentException e) {
                    ctx.status(400).json(Map.of(
                        "error", "Invalid rule type",
                        "message", "Type must be 'request' or 'response'",
                        "valid_types", List.of("request", "response")
                    ));
                    return;
                }
                
                String ruleId = handler.proxyInterceptionService.addRule(name, ruleType, conditions, actions);
                
                ctx.json(Map.of(
                    "rule_id", ruleId,
                    "name", name,
                    "type", typeStr,
                    "status", "created",
                    "message", "Real-time interception rule created successfully (2025.8+)"
                ));
                
            } catch (Exception e) {
                logger.error("Failed to create interception rule", e);
                ctx.status(500).json(Map.of(
                    "error", "Failed to create rule",
                    "message", ErrorMessages.forClient(e)
                ));
            }
        });
        
        app.get("/proxy/intercept/rules", ctx -> {
            try {
                if (handler.proxyInterceptionService == null) {
                    ctx.json(Map.of("rules", Map.of(), "total_rules", 0));
                    return;
                }
                
                Map<String, Map<String, Object>> rules = handler.proxyInterceptionService.getAllRules();
                ctx.json(Map.of(
                    "rules", rules,
                    "total_rules", rules.size(),
                    "api_version", "2025.8+"
                ));
                
            } catch (Exception e) {
                logger.error("Failed to get interception rules", e);
                ctx.status(500).json(Map.of(
                    "error", "Failed to get rules",
                    "message", ErrorMessages.forClient(e)
                ));
            }
        });
        
        // Toggle intercept rule (POST method due to Javalin PUT issues)
        app.post("/proxy/intercept/rules/{ruleId}/toggle", ctx -> {
            try {
                String ruleId = ctx.pathParam("ruleId");
                Map<String, Object> requestData = JsonBody.readObject(ctx);
                if (requestData == null) {
                    return;
                }
                
                if (!requestData.containsKey("enabled")) {
                    ctx.status(400).json(Map.of(
                        "error", "Missing required field",
                        "message", "Field 'enabled' is required",
                        "required_fields", List.of("enabled")
                    ));
                    return;
                }
                
                boolean enabled = Boolean.TRUE.equals(requestData.get("enabled"));
                
                if (handler.proxyInterceptionService == null) {
                    ctx.status(503).json(Map.of(
                        "error", "Service unavailable",
                        "message", "Proxy interception service is not initialized"
                    ));
                    return;
                }
                
                boolean success = handler.proxyInterceptionService.toggleRule(ruleId, enabled);
                
                if (success) {
                    ctx.json(Map.of(
                        "rule_id", ruleId,
                        "enabled", enabled,
                        "message", "Rule " + (enabled ? "enabled" : "disabled") + " successfully",
                        "api_version", "2025.8+"
                    ));
                } else {
                    ctx.status(404).json(Map.of(
                        "error", "Rule not found",
                        "message", "No interception rule found with ID: " + ruleId,
                        "rule_id", ruleId
                    ));
                }
                
            } catch (Exception e) {
                logger.error("Failed to toggle interception rule", e);
                ctx.status(500).json(Map.of(
                    "error", "Failed to toggle rule",
                    "message", ErrorMessages.forClient(e)
                ));
            }
        });
        
        // Delete intercept rule (POST method due to Javalin DELETE issues)
        app.post("/proxy/intercept/rules/{ruleId}/delete", ctx -> {
            try {
                String ruleId = ctx.pathParam("ruleId");
                
                if (handler.proxyInterceptionService == null) {
                    ctx.status(503).json(Map.of(
                        "error", "Service unavailable", 
                        "message", "Proxy interception service is not initialized"
                    ));
                    return;
                }
                
                boolean success = handler.proxyInterceptionService.removeRule(ruleId);
                
                if (success) {
                    ctx.json(Map.of(
                        "rule_id", ruleId,
                        "message", "Interception rule deleted successfully",
                        "status", "deleted",
                        "api_version", "2025.8+"
                    ));
                } else {
                    ctx.status(404).json(Map.of(
                        "error", "Rule not found",
                        "message", "No interception rule found with ID: " + ruleId,
                        "rule_id", ruleId
                    ));
                }
                
            } catch (Exception e) {
                logger.error("Failed to delete interception rule", e);
                ctx.status(500).json(Map.of(
                    "error", "Failed to delete rule",
                    "message", ErrorMessages.forClient(e)
                ));
            }
        });
        
        // Interactive Examples API
        app.get("/examples", ctx -> {
            Map<String, Object> examples = generateInteractiveExamples();
            ctx.json(examples);
        });
        
        app.get("/examples/{method}/{path}", ctx -> {
            String method = ctx.pathParam("method").toUpperCase();
            String path = "/" + ctx.pathParam("path");
            Map<String, Object> example = generateEndpointExamples(method, path);
            ctx.json(example);
        });
    }

    /**
     * Generates OpenAPI 3.0 specification for the REST API.
     * 
     * @return OpenAPI specification as a Map
     */
    private Map<String, Object> generateOpenApiSpec() {
        Map<String, Object> spec = new HashMap<>();
        
        // OpenAPI version and info
        spec.put("openapi", "3.0.3");
        
        Map<String, Object> info = new HashMap<>();
        info.put("title", "burp2api - Burp Suite REST API Extension");
        info.put("version", BurpApiExtension.getVersion());
        info.put("description", "REST API extension for Burp Suite Professional that enables programmatic access to proxy traffic, scanner functionality, scope management, and collaborative testing workflows. Features advanced response analysis, real-time proxy interception, and enhanced security testing capabilities using Montoya API 2025.8+.");
        spec.put("info", info);
        
        // Servers
        spec.put("servers", List.of(
            Map.of("url", "http://localhost:" + config.getPort(), "description", "Local Burp API Server")
        ));
        
        // Paths - dynamically generate from endpoint list
        Map<String, Object> paths = new HashMap<>();
        List<Map<String, String>> endpoints = handler.getEndpointList();
        
        for (Map<String, String> endpoint : endpoints) {
            String path = endpoint.get("path");
            String method = endpoint.get("method").toLowerCase();
            String description = endpoint.get("description");
            
            // Create path object if it doesn't exist
            paths.computeIfAbsent(path, k -> new HashMap<String, Object>());
            Map<String, Object> pathObject = (Map<String, Object>) paths.get(path);
            
            // Create operation object
            Map<String, Object> operation = new HashMap<>();
            operation.put("summary", description);
            operation.put("description", description);
            operation.put("tags", List.of(getTagForPath(path)));
            
            // Add responses
            Map<String, Object> responses = new HashMap<>();
            responses.put("200", Map.of(
                "description", "Successful response",
                "content", Map.of(
                    "application/json", Map.of(
                        "schema", Map.of("type", "object")
                    )
                )
            ));
            responses.put("400", Map.of("description", "Bad request"));
            responses.put("500", Map.of("description", "Internal server error"));
            operation.put("responses", responses);
            
            pathObject.put(method, operation);
        }
        
        spec.put("paths", paths);
        
        // Tags
        spec.put("tags", List.of(
            Map.of("name", "General", "description", "General API information"),
            Map.of("name", "Proxy", "description", "Proxy traffic management with advanced analytics, response analysis, and real-time interception (Montoya API 2025.8+)"),
            Map.of("name", "Scope", "description", "Scope management with intelligent caching"),
            Map.of("name", "Scanner", "description", "Scanner and vulnerability management"),
            Map.of("name", "Auth", "description", "Authentication and session management"),
            Map.of("name", "Session", "description", "Session tag management and auto-generation"),
            Map.of("name", "Collaborator", "description", "Collaborator integration for out-of-band testing"),
            Map.of("name", "BChecks", "description", "BCheck import, validation, and management"),
            Map.of("name", "Configuration", "description", "burp2api extension configuration, profiles, and per-project databases"),
            Map.of("name", "Documentation", "description", "API documentation and collections")
        ));
        
        return spec;
    }

    /**
     * Determines the appropriate tag for an API path.
     */
    private String getTagForPath(String path) {
        if (path.startsWith("/proxy")) return "Proxy";
        if (path.startsWith("/scope")) return "Scope";
        if (path.startsWith("/scanner")) return "Scanner";
        if (path.startsWith("/auth")) return "Auth";
        if (path.startsWith("/session")) return "Session";
        if (path.startsWith("/collaborator")) return "Collaborator";
        if (path.startsWith("/bchecks")) return "BChecks";
        if (path.startsWith("/config")) return "Configuration";
        if (path.startsWith("/docs") || path.startsWith("/openapi") || path.startsWith("/postman")
                || path.startsWith("/examples")) return "Documentation";
        return "General";
    }

    /**
     * Generates Swagger UI HTML page.
     * 
     * @return HTML content for Swagger UI
     */
    private String generateSwaggerUI() {
        return "<!DOCTYPE html>\n" +
               "<html lang=\"en\">\n" +
               "<head>\n" +
               "    <meta charset=\"UTF-8\">\n" +
               "    <title>burp2api v" + BurpApiExtension.getVersion() + " Documentation</title>\n" +
               "    <link rel=\"stylesheet\" type=\"text/css\" href=\"https://unpkg.com/swagger-ui-dist@4.15.5/swagger-ui.css\" />\n" +
               "    <style>\n" +
               "        html { box-sizing: border-box; overflow: -moz-scrollbars-vertical; overflow-y: scroll; }\n" +
               "        *, *:before, *:after { box-sizing: inherit; }\n" +
               "        body { margin:0; background: #fafafa; }\n" +
               "        .swagger-ui .topbar { display: none; }\n" +
               "        .custom-header { background: #1f2937; color: white; padding: 20px; text-align: center; }\n" +
               "        .custom-header h1 { margin: 0; font-size: 2rem; }\n" +
               "        .custom-header p { margin: 10px 0 0 0; opacity: 0.8; }\n" +
               "        .custom-header .features { margin: 15px 0 0 0; font-size: 0.9rem; }\n" +
               "        .custom-header .features span { margin: 0 10px; padding: 3px 8px; background: rgba(255,255,255,0.1); border-radius: 3px; }\n" +
               "    </style>\n" +
               "</head>\n" +
               "<body>\n" +
               "    <div class=\"custom-header\">\n" +
               "        <h1>🚀 burp2api v" + BurpApiExtension.getVersion() + "</h1>\n" +
               "        <p>Comprehensive REST API for traffic management and scripting</p>\n" +
               "        <div class=\"features\">\n" +
               "            <span>🚀 Performance Optimized</span>\n" +
               "            <span>🏷️ Auto Session Tags</span>\n" +
               "            <span>📊 Real-time Monitoring</span>\n" +
               "            <span>🎯 Intelligent Caching</span>\n" +
               "        </div>\n" +
               "    </div>\n" +
               "    <div id=\"swagger-ui\"></div>\n" +
               "    <script src=\"https://unpkg.com/swagger-ui-dist@4.15.5/swagger-ui-bundle.js\"></script>\n" +
               "    <script src=\"https://unpkg.com/swagger-ui-dist@4.15.5/swagger-ui-standalone-preset.js\"></script>\n" +
               "    <script>\n" +
               "    window.onload = function() {\n" +
               "        const ui = SwaggerUIBundle({\n" +
               "            url: 'http://localhost:" + config.getPort() + "/openapi',\n" +
               "            dom_id: '#swagger-ui',\n" +
               "            deepLinking: true,\n" +
               "            presets: [\n" +
               "                SwaggerUIBundle.presets.apis,\n" +
               "                SwaggerUIStandalonePreset\n" +
               "            ],\n" +
               "            plugins: [\n" +
               "                SwaggerUIBundle.plugins.DownloadUrl\n" +
               "            ],\n" +
               "            layout: 'StandaloneLayout'\n" +
               "        });\n" +
               "    };\n" +
               "    </script>\n" +
               "</body>\n" +
               "</html>";
    }

    /**
     * Generates a Postman collection for the REST API.
     * 
     * @return Postman collection as a Map
     */
    private Map<String, Object> generatePostmanCollection() {
        Map<String, Object> collection = new HashMap<>();
        
        // Collection info
        Map<String, Object> info = new HashMap<>();
        info.put("name", "burp2api v" + BurpApiExtension.getVersion());
        info.put("description", "Comprehensive REST API for Burp Suite traffic management and scripting with performance optimizations, auto session tag generation, and enhanced monitoring capabilities");
        info.put("schema", "https://schema.getpostman.com/json/collection/v2.1.0/collection.json");
        collection.put("info", info);
        
        // Variables
        List<Map<String, Object>> variables = new ArrayList<>();
        variables.add(Map.of(
            "key", "baseUrl",
            "value", "http://localhost:" + config.getPort(),
            "type", "string"
        ));
        collection.put("variable", variables);
        
        // Items (endpoints)
        List<Map<String, Object>> items = new ArrayList<>();
        List<Map<String, String>> endpoints = handler.getEndpointList();
        
        // Group endpoints by category
        Map<String, List<Map<String, String>>> groupedEndpoints = new HashMap<>();
        for (Map<String, String> endpoint : endpoints) {
            String tag = getTagForPath(endpoint.get("path"));
            groupedEndpoints.computeIfAbsent(tag, k -> new ArrayList<>()).add(endpoint);
        }
        
        // Create folders for each category
        for (Map.Entry<String, List<Map<String, String>>> entry : groupedEndpoints.entrySet()) {
            String category = entry.getKey();
            List<Map<String, String>> categoryEndpoints = entry.getValue();
            
            Map<String, Object> folder = new HashMap<>();
            folder.put("name", category);
            folder.put("description", "Endpoints for " + category.toLowerCase() + " operations");
            
            List<Map<String, Object>> folderItems = new ArrayList<>();
            for (Map<String, String> endpoint : categoryEndpoints) {
                Map<String, Object> item = new HashMap<>();
                item.put("name", endpoint.get("description"));
                
                Map<String, Object> request = new HashMap<>();
                request.put("method", endpoint.get("method"));
                request.put("url", Map.of(
                    "raw", "{{baseUrl}}" + endpoint.get("path"),
                    "host", List.of("{{baseUrl}}"),
                    "path", List.of(endpoint.get("path").substring(1).split("/"))
                ));
                
                // Add headers for POST/PUT requests
                if ("POST".equals(endpoint.get("method")) || "PUT".equals(endpoint.get("method"))) {
                    request.put("header", List.of(
                        Map.of("key", "Content-Type", "value", "application/json")
                    ));
                    
                    // Add example body for common endpoints
                    if (endpoint.get("path").contains("/proxy/send")) {
                        request.put("body", Map.of(
                            "mode", "raw",
                            "raw", "{\n  \"method\": \"GET\",\n  \"url\": \"https://example.com\",\n  \"session_tag\": \"test\"\n}"
                        ));
                    } else if (endpoint.get("path").contains("/auth/cookies")) {
                        request.put("body", Map.of(
                            "mode", "raw",
                            "raw", "{\n  \"cookie\": {\n    \"name\": \"session_id\",\n    \"value\": \"abc123\",\n    \"domain\": \"example.com\"\n  }\n}"
                        ));
                    } else if (endpoint.get("path").contains("/session/tag")) {
                        request.put("body", Map.of(
                            "mode", "raw",
                            "raw", "{\n  \"session_tag\": \"my_custom_session\"\n}"
                        ));
                    } else if (endpoint.get("path").contains("/collaborator/generate")) {
                        request.put("body", Map.of(
                            "mode", "raw",
                            "raw", "{\n  \"custom_data\": \"test\",\n  \"count\": 3,\n  \"session_tag\": \"collaborator_test\"\n}"
                        ));
                    }
                }
                
                item.put("request", request);
                folderItems.add(item);
            }
            
            folder.put("item", folderItems);
            items.add(folder);
        }
        
        collection.put("item", items);
        
        return collection;
    }

    /**
     * Generate interactive examples for documentation
     */
    private Map<String, Object> generateInteractiveExamples() {
        Map<String, Object> examples = new HashMap<>();
        examples.put("html", "<div class='interactive-examples'><h3>Try these examples:</h3>" +
                            "<p>Click any endpoint above to test it interactively</p></div>");
        examples.put("examples", List.of("GET /", "GET /health", "GET /version"));
        return examples;
    }

    /**
     * Generate endpoint examples
     */
    private Map<String, Object> generateEndpointExamples(String method, String path) {
        Map<String, Object> example = new HashMap<>();
        example.put("method", method);
        example.put("path", path);
        example.put("html", String.format("<div class='endpoint-example'>" +
                                         "<h4>%s %s</h4>" +
                                         "<p>Example usage and parameters</p>" +
                                         "</div>", method, path));
        return example;
    }
}
