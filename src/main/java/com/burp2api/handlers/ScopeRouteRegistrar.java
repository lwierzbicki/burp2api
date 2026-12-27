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
 * Target-scope routes and Burp project/user configuration import-export routes.
 * Extracted verbatim from {@link RouteHandler}; shared helpers are reached through it.
 */
class ScopeRouteRegistrar {
    private static final Logger logger = LoggerFactory.getLogger(ScopeRouteRegistrar.class);

    private final RouteHandler handler;
    private final MontoyaApi api;
    private final DatabaseService databaseService;
    private final ApiConfig config;
    private final ObjectMapper objectMapper;

    ScopeRouteRegistrar(RouteHandler handler) {
        this.handler = handler;
        this.api = handler.api;
        this.databaseService = handler.databaseService;
        this.config = handler.config;
        this.objectMapper = handler.objectMapper;
    }

    /**
     * Registers scope-related routes.
     */
    void registerScopeRoutes(Javalin app) {
        //  Get current scope - Now enhanced with actual project scope data
        app.get("/scope/current", ctx -> {
            try {
                Map<String, Object> response = new HashMap<>();
                
                // Get the actual project scope configuration from Burp
                try {
                    // Export the full project configuration and extract scope from target.scope
                    String projectConfigJson = api.burpSuite().exportProjectOptionsAsJson();
                    
                    // Parse the JSON to extract scope information
                    ObjectMapper mapper = new ObjectMapper();
                    JsonNode projectConfig = mapper.readTree(projectConfigJson);
                    JsonNode scopeConfig = projectConfig.path("target").path("scope");
                    
                    if (!scopeConfig.isMissingNode()) {
                        response.put("scope_configuration", scopeConfig);
                        response.put("source", "current_project_file");
                        
                        // Extract and format scope rules for easier consumption
                        Map<String, Object> scopeSummary = new HashMap<>();
                        JsonNode includeInScope = scopeConfig.path("include");
                        JsonNode excludeFromScope = scopeConfig.path("exclude");
                        
                        if (!includeInScope.isMissingNode() && includeInScope.isArray()) {
                            List<Map<String, Object>> includeRules = new ArrayList<>();
                            for (JsonNode rule : includeInScope) {
                                Map<String, Object> ruleMap = new HashMap<>();
                                ruleMap.put("enabled", rule.path("enabled").asBoolean());
                                ruleMap.put("prefix", rule.path("prefix").asText());
                                ruleMap.put("include_subdomains", rule.path("include_subdomains").asBoolean());
                                // Handle legacy format compatibility
                                if (rule.has("file")) ruleMap.put("file", rule.path("file").asText());
                                if (rule.has("host")) ruleMap.put("host", rule.path("host").asText());
                                if (rule.has("port")) ruleMap.put("port", rule.path("port").asText());
                                if (rule.has("protocol")) ruleMap.put("protocol", rule.path("protocol").asText());
                                includeRules.add(ruleMap);
                            }
                            scopeSummary.put("include_rules", includeRules);
                            scopeSummary.put("include_count", includeRules.size());
                        }
                        
                        if (!excludeFromScope.isMissingNode() && excludeFromScope.isArray()) {
                            List<Map<String, Object>> excludeRules = new ArrayList<>();
                            for (JsonNode rule : excludeFromScope) {
                                Map<String, Object> ruleMap = new HashMap<>();
                                ruleMap.put("enabled", rule.path("enabled").asBoolean());
                                ruleMap.put("prefix", rule.path("prefix").asText());
                                ruleMap.put("include_subdomains", rule.path("include_subdomains").asBoolean());
                                // Handle legacy format compatibility
                                if (rule.has("file")) ruleMap.put("file", rule.path("file").asText());
                                if (rule.has("host")) ruleMap.put("host", rule.path("host").asText());
                                if (rule.has("port")) ruleMap.put("port", rule.path("port").asText());
                                if (rule.has("protocol")) ruleMap.put("protocol", rule.path("protocol").asText());
                                excludeRules.add(ruleMap);
                            }
                            scopeSummary.put("exclude_rules", excludeRules);
                            scopeSummary.put("exclude_count", excludeRules.size());
                        }
                        
                        // Add advanced mode info
                        scopeSummary.put("advanced_mode", scopeConfig.path("advanced_mode").asBoolean());
                        
                        response.put("scope_summary", scopeSummary);
                        
                    } else {
                        response.put("scope_configuration", null);
                        response.put("message", "No scope configuration found in current project");
                    }
                    
                } catch (Exception scopeError) {
                    logger.warn("Failed to read project scope configuration: {}", scopeError.getMessage());
                    response.put("scope_configuration", null);
                    response.put("error", "Failed to read project scope: " + ErrorMessages.forClient(scopeError));
                }
                
                // Add API capabilities information
                response.put("api_capabilities", Map.of(
                    "can_read_project_scope", true,
                    "can_check_individual_urls", true,
                    "can_add_to_scope", true,
                    "can_exclude_from_scope", true,
                    "can_enumerate_all_rules", true
                ));
                
                response.put("available_endpoints", List.of(
                    "POST /scope/exclude - Add URLs to exclusion",
                    "POST /scope/import - Add URLs to scope",  
                    "GET /scope/check?url=<url> - Check if URL is in scope",
                    "GET /scope/current - Get current project scope configuration",
                    "GET /scope/project-config - Export full project configuration or specific sections (optional: sections=target.scope,project_options.connections)",
                    "POST /scope/project-config - Import project options (e.g. a resource-pool template to throttle scans on low memory)"
                ));
                response.put("timestamp", System.currentTimeMillis());

                ctx.json(response);
                
            } catch (Exception e) {
                logger.error("Failed to get current scope", e);
                ctx.status(500).json(Map.of(
                    "error", "Failed to retrieve scope",
                    "message", ErrorMessages.forClient(e)
                ));
            }
        });
        
        //  Check if URL is in scope
        app.get("/scope/check", ctx -> {
            try {
                String url = ctx.queryParam("url");
                if (url == null || url.isEmpty()) {
                    ctx.status(400).json(Map.of(
                        "error", "Missing URL parameter",
                        "message", "Please provide a URL to check",
                        "example", "/scope/check?url=https://example.com/test"
                    ));
                    return;
                }
                
                boolean inScope = api.scope().isInScope(url);
                
                Map<String, Object> response = new HashMap<>();
                response.put("url", url);
                response.put("in_scope", inScope);
                response.put("timestamp", System.currentTimeMillis());
                
                ctx.json(response);
                
            } catch (Exception e) {
                logger.error("Failed to check scope for URL", e);
                ctx.status(500).json(Map.of(
                    "error", "Scope check failed",
                    "message", ErrorMessages.forClient(e)
                ));
            }
        });
        
        //  Exclude URLs from scope
        app.post("/scope/exclude", ctx -> {
            try {
                Map<String, Object> requestData = JsonBody.readObject(ctx);
                if (requestData == null) {
                    return;
                }
                
                List<String> urlsToExclude = new ArrayList<>();
                
                // Handle single URL or list of URLs
                if (requestData.containsKey("url")) {
                    urlsToExclude.add((String) requestData.get("url"));
                } else if (requestData.containsKey("urls")) {
                    List<Object> urls = (List<Object>) requestData.get("urls");
                    for (Object url : urls) {
                        urlsToExclude.add(url.toString());
                    }
                } else {
                    ctx.status(400).json(Map.of(
                        "error", "Missing URL data",
                        "message", "Must provide either 'url' or 'urls' parameter",
                        "examples", Map.of(
                            "single_url", Map.of("url", "https://example.com/admin/*"),
                            "multiple_urls", Map.of("urls", List.of("https://example.com/login", "https://example.com/logout"))
                        )
                    ));
                    return;
                }
                
                List<String> excludedUrls = new ArrayList<>();
                List<String> errors = new ArrayList<>();
                
                // Add each URL to exclusion rules
                for (String url : urlsToExclude) {
                    try {
                        api.scope().excludeFromScope(url);
                        excludedUrls.add(url);
                        logger.info("Added URL to exclusion scope: {}", url);
                    } catch (Exception e) {
                        logger.error("Failed to exclude URL from scope: {}", url, e);
                        errors.add("Failed to exclude '" + url + "': " + ErrorMessages.forClient(e));
                    }
                }
                
                Map<String, Object> response = new HashMap<>();
                response.put("excluded_count", excludedUrls.size());
                response.put("excluded_urls", excludedUrls);
                response.put("timestamp", System.currentTimeMillis());
                
                if (!errors.isEmpty()) {
                    response.put("errors", errors);
                    response.put("partial_success", true);
                }
                
                if (excludedUrls.isEmpty()) {
                    ctx.status(400).json(response);
                } else {
                    ctx.json(response);
                }
                
            } catch (Exception e) {
                logger.error("Failed to exclude URLs from scope", e);
                ctx.status(500).json(Map.of(
                    "error", "Scope exclusion failed",
                    "message", ErrorMessages.forClient(e)
                ));
            }
        });
        
        
        //  Import URLs to scope
        app.post("/scope/import", ctx -> {
            try {
                String contentType = ctx.contentType();
                String body = ctx.body();
                
                if (body.isEmpty()) {
                    ctx.status(400).json(Map.of(
                        "error", "Empty request body",
                        "message", "Please provide URLs in JSON format or as plain text list"
                    ));
                    return;
                }
                
                String sessionTag = ctx.queryParam("session_tag");
                String scopeType = ctx.queryParam("type");
                if (scopeType == null) {
                    scopeType = "include"; // Default to include
                }
                
                if (!"include".equals(scopeType) && !"exclude".equals(scopeType)) {
                    ctx.status(400).json(Map.of(
                        "error", "Invalid scope type",
                        "message", "Scope type must be 'include' or 'exclude'",
                        "received", scopeType
                    ));
                    return;
                }
                
                List<String> urlsToImport = new ArrayList<>();
                
                // Parse input based on content type
                if (contentType != null && contentType.contains("application/json") || body.trim().startsWith("{") || body.trim().startsWith("[")) {
                    // Parse as JSON
                    try {
                        if (body.trim().startsWith("[")) {
                            // Array of URLs
                            List<Object> urls = objectMapper.readValue(body, List.class);
                            for (Object url : urls) {
                                urlsToImport.add(url.toString());
                            }
                        } else {
                            // Object with URLs array
                            Map<String, Object> data = objectMapper.readValue(body, Map.class);
                            if (data.containsKey("urls")) {
                                List<Object> urls = (List<Object>) data.get("urls");
                                for (Object url : urls) {
                                    urlsToImport.add(url.toString());
                                }
                            } else {
                                ctx.status(400).json(Map.of(
                                    "error", "Invalid JSON format",
                                    "message", "JSON object must contain 'urls' array",
                                    "example", Map.of("urls", List.of("https://example.com/*", "https://test.com/api/*"))
                                ));
                                return;
                            }
                        }
                    } catch (Exception e) {
                        ctx.status(400).json(Map.of(
                            "error", "Invalid JSON",
                            "message", "Failed to parse JSON: " + ErrorMessages.forClient(e)
                        ));
                        return;
                    }
                } else {
                    // Parse as plain text (one URL per line)
                    String[] lines = body.split("\n");
                    for (String line : lines) {
                        line = line.trim();
                        if (!line.isEmpty() && !line.startsWith("#")) { // Skip empty lines and comments
                            urlsToImport.add(line);
                        }
                    }
                }
                
                if (urlsToImport.isEmpty()) {
                    ctx.status(400).json(Map.of(
                        "error", "No URLs found",
                        "message", "No valid URLs found in the input data"
                    ));
                    return;
                }
                
                List<String> addedUrls = new ArrayList<>();
                List<String> errors = new ArrayList<>();
                
                // Add each URL to scope
                for (String url : urlsToImport) {
                    try {
                        if ("include".equals(scopeType)) {
                            api.scope().includeInScope(url);
                        } else if ("exclude".equals(scopeType)) {
                            api.scope().excludeFromScope(url);
                        }
                        
                        addedUrls.add(url);
                        logger.info("Added URL to {} scope: {}", scopeType, url);
                        
                        // Store in database if session tag provided
                        if (sessionTag != null) {
                            databaseService.storeRawTraffic(
                                "SCOPE_IMPORT", url, handler.extractHostFromUrl(url), 
                                "Scope-Type: " + scopeType, "",
                                "", "", null, sessionTag
                            );
                        }
                        
                    } catch (Exception e) {
                        logger.error("Failed to add URL to {} scope: {}", scopeType, url, e);
                        errors.add("Failed to add '" + url + "': " + ErrorMessages.forClient(e));
                    }
                }
                
                Map<String, Object> response = new HashMap<>();
                response.put("imported_count", addedUrls.size());
                response.put("imported_urls", addedUrls);
                response.put("scope_type", scopeType);
                response.put("session_tag", sessionTag);
                response.put("timestamp", System.currentTimeMillis());
                
                if (!errors.isEmpty()) {
                    response.put("errors", errors);
                    response.put("partial_success", true);
                }
                
                if (addedUrls.isEmpty()) {
                    ctx.status(400).json(response);
                } else {
                    ctx.json(response);
                }
                
            } catch (Exception e) {
                logger.error("Failed to import URLs to scope", e);
                ctx.status(500).json(Map.of(
                    "error", "Scope import failed",
                    "message", ErrorMessages.forClient(e)
                ));
            }
        });
        
        // Reset scope - Clear all include/exclude rules using proper Montoya API
        app.post("/scope/reset", ctx -> {
            try {
                Map<String, Object> response = new HashMap<>();
                List<String> clearedIncludes = new ArrayList<>();
                List<String> clearedExcludes = new ArrayList<>();
                List<String> errors = new ArrayList<>();
                
                // Get current scope configuration from project
                try {
                    String projectConfigJson = api.burpSuite().exportProjectOptionsAsJson();
                    ObjectMapper mapper = new ObjectMapper();
                    JsonNode projectConfig = mapper.readTree(projectConfigJson);
                    JsonNode scopeConfig = projectConfig.path("target").path("scope");
                    
                    if (!scopeConfig.isMissingNode()) {
                        // Process include rules - exclude them to clear
                        JsonNode includeRules = scopeConfig.path("include");
                        if (includeRules.isArray()) {
                            for (JsonNode includeRule : includeRules) {
                                if (includeRule.path("enabled").asBoolean(true)) {
                                    String prefix = includeRule.path("prefix").asText();
                                    if (!prefix.isEmpty()) {
                                        try {
                                            api.scope().excludeFromScope(prefix);
                                            clearedIncludes.add(prefix);
                                            logger.info("Cleared include rule: {}", prefix);
                                        } catch (Exception e) {
                                            errors.add("Failed to clear include rule " + prefix + ": " + ErrorMessages.forClient(e));
                                            logger.error("Failed to clear include rule: {}", prefix, e);
                                        }
                                    }
                                }
                            }
                        }
                        
                        // Process exclude rules - include them to remove exclusions
                        JsonNode excludeRules = scopeConfig.path("exclude");
                        if (excludeRules.isArray()) {
                            for (JsonNode excludeRule : excludeRules) {
                                if (excludeRule.path("enabled").asBoolean(true)) {
                                    String prefix = excludeRule.path("prefix").asText();
                                    if (!prefix.isEmpty()) {
                                        try {
                                            api.scope().includeInScope(prefix);
                                            clearedExcludes.add(prefix);
                                            logger.info("Cleared exclude rule: {}", prefix);
                                        } catch (Exception e) {
                                            errors.add("Failed to clear exclude rule " + prefix + ": " + ErrorMessages.forClient(e));
                                            logger.error("Failed to clear exclude rule: {}", prefix, e);
                                        }
                                    }
                                }
                            }
                        }
                        
                        response.put("message", "Scope reset completed successfully");
                        response.put("cleared_includes", clearedIncludes);
                        response.put("cleared_excludes", clearedExcludes);
                        response.put("includes_cleared_count", clearedIncludes.size());
                        response.put("excludes_cleared_count", clearedExcludes.size());
                        response.put("total_rules_processed", clearedIncludes.size() + clearedExcludes.size());
                        
                        if (!errors.isEmpty()) {
                            response.put("errors", errors);
                            response.put("partial_success", true);
                        }
                        
                        // Log the reset action
                        logger.info("Scope reset completed: {} includes cleared, {} excludes cleared", 
                                   clearedIncludes.size(), clearedExcludes.size());
                        
                    } else {
                        response.put("message", "No scope configuration found - scope already empty");
                        response.put("cleared_includes", clearedIncludes);
                        response.put("cleared_excludes", clearedExcludes);
                    }
                    
                } catch (Exception configError) {
                    logger.error("Failed to read project scope configuration for reset", configError);
                    response.put("error", "Failed to read scope configuration");
                    response.put("message", "Could not access current scope rules: " + ErrorMessages.forClient(configError));
                    ctx.status(500).json(response);
                    return;
                }
                
                response.put("timestamp", System.currentTimeMillis());
                response.put("operation", "scope_reset");
                response.put("api_version", "2025.8+");
                
                if (errors.isEmpty()) {
                    ctx.json(response);
                } else {
                    ctx.status(207).json(response); // 207 Multi-Status for partial success
                }
                
            } catch (Exception e) {
                logger.error("Failed to reset scope", e);
                ctx.status(500).json(Map.of(
                    "error", "Scope reset failed",
                    "message", ErrorMessages.forClient(e),
                    "timestamp", System.currentTimeMillis()
                ));
            }
        });
        
        //  Export full project configuration
        app.get("/scope/project-config", ctx -> {
            try {
                String sections = ctx.queryParam("sections");
                String configJson;
                
                if (sections != null && !sections.isEmpty()) {
                    // Export specific sections (comma-separated)
                    String[] sectionPaths = sections.split(",");
                    for (int i = 0; i < sectionPaths.length; i++) {
                        sectionPaths[i] = sectionPaths[i].trim();
                    }
                    configJson = api.burpSuite().exportProjectOptionsAsJson(sectionPaths);
                } else {
                    // Export full project configuration
                    configJson = api.burpSuite().exportProjectOptionsAsJson();
                }
                
                // Parse and return as structured JSON
                ObjectMapper mapper = new ObjectMapper();
                JsonNode configNode = mapper.readTree(configJson);
                
                Map<String, Object> response = new HashMap<>();
                response.put("project_configuration", configNode);
                response.put("source", "current_project_file");
                response.put("sections_requested", sections != null ? Arrays.asList(sections.split(",")) : "all");
                response.put("timestamp", System.currentTimeMillis());
                
                ctx.json(response);
                
            } catch (Exception e) {
                logger.error("Failed to export project configuration", e);
                ctx.status(500).json(Map.of(
                    "error", "Failed to export project configuration",
                    "message", ErrorMessages.forClient(e)
                ));
            }
        });

        // Import project configuration (ticket #13, Phase 3). The Montoya-path
        // throttle lever: apply a resource-pool template (concurrency + request
        // throttle) so audits complete on a memory-constrained JVM, without
        // needing the built-in REST API. Accepts either a raw project-options
        // object or the export-shaped {"project_configuration": {...}} wrapper,
        // so a GET /scope/project-config export round-trips.
        app.post("/scope/project-config", ctx -> {
            try {
                ObjectMapper mapper = new ObjectMapper();
                String rawBody = ctx.body();
                JsonNode body = (rawBody == null || rawBody.isBlank())
                    ? null
                    : mapper.readTree(rawBody);

                String importJson;
                List<String> sections;
                try {
                    importJson = com.burp2api.services.ProjectConfigImportMapper.toImportJson(body);
                    sections = com.burp2api.services.ProjectConfigImportMapper.importedSections(body);
                } catch (IllegalArgumentException e) {
                    ctx.status(400).json(Map.of(
                        "error", "Invalid project configuration",
                        "message", ErrorMessages.forClient(e),
                        "hint", "Send a JSON object of project options (e.g. {\"project_options\":"
                            + "{\"connections\":{\"resource_pool\":{...}}}}) or a "
                            + "GET /scope/project-config export."
                    ));
                    return;
                }

                api.burpSuite().importProjectOptionsFromJson(importJson);

                Map<String, Object> response = new HashMap<>();
                response.put("imported", true);
                response.put("sections_imported", sections);
                response.put("message", "Project options imported into the current Burp project.");
                response.put("timestamp", System.currentTimeMillis());
                ctx.json(response);

            } catch (Exception e) {
                logger.error("Failed to import project configuration", e);
                ctx.status(500).json(Map.of(
                    "error", "Failed to import project configuration",
                    "message", ErrorMessages.forClient(e)
                ));
            }
        });

        // Export user options (ticket #14). User options are where the built-in
        // REST API service settings live (Settings -> Suite -> REST API), which
        // project options do not carry. This is the enabler for capturing the
        // keyless `rest_api` block over the API without the UI, e.g.
        // GET /config/user-config?sections=user_options.rest_api. Never logs the
        // exported body (it can contain an API key if one is configured).
        app.get("/config/user-config", ctx -> {
            try {
                String sections = ctx.queryParam("sections");
                String configJson;

                if (sections != null && !sections.isEmpty()) {
                    // Export specific sections (comma-separated)
                    String[] sectionPaths = sections.split(",");
                    for (int i = 0; i < sectionPaths.length; i++) {
                        sectionPaths[i] = sectionPaths[i].trim();
                    }
                    configJson = api.burpSuite().exportUserOptionsAsJson(sectionPaths);
                } else {
                    // Export full user configuration
                    configJson = api.burpSuite().exportUserOptionsAsJson();
                }

                // Parse and return as structured JSON
                ObjectMapper mapper = new ObjectMapper();
                JsonNode configNode = mapper.readTree(configJson);

                Map<String, Object> response = new HashMap<>();
                response.put("user_configuration", configNode);
                response.put("source", "current_user_options");
                response.put("sections_requested", sections != null ? Arrays.asList(sections.split(",")) : "all");
                response.put("timestamp", System.currentTimeMillis());

                ctx.json(response);

            } catch (Exception e) {
                logger.error("Failed to export user configuration", e);
                ctx.status(500).json(Map.of(
                    "error", "Failed to export user configuration",
                    "message", ErrorMessages.forClient(e)
                ));
            }
        });

        // Import user options (ticket #14). Symmetric with the export above and
        // with POST /scope/project-config: apply a captured user-options block
        // (e.g. the keyless `rest_api` service settings from
        // user-options.template.json) to the running Burp. Accepts either a raw
        // user-options object or the export-shaped {"user_configuration": {...}}
        // wrapper, so a GET /config/user-config export round-trips.
        app.post("/config/user-config", ctx -> {
            try {
                ObjectMapper mapper = new ObjectMapper();
                String rawBody = ctx.body();
                JsonNode body = (rawBody == null || rawBody.isBlank())
                    ? null
                    : mapper.readTree(rawBody);

                String importJson;
                List<String> sections;
                try {
                    importJson = com.burp2api.services.UserConfigImportMapper.toImportJson(body);
                    sections = com.burp2api.services.UserConfigImportMapper.importedSections(body);
                } catch (IllegalArgumentException e) {
                    ctx.status(400).json(Map.of(
                        "error", "Invalid user configuration",
                        "message", ErrorMessages.forClient(e),
                        "hint", "Send a JSON object of user options (e.g. {\"user_options\":"
                            + "{\"rest_api\":{...}}}) or a GET /config/user-config export."
                    ));
                    return;
                }

                api.burpSuite().importUserOptionsFromJson(importJson);

                Map<String, Object> response = new HashMap<>();
                response.put("imported", true);
                response.put("sections_imported", sections);
                response.put("message", "User options imported into the running Burp instance.");
                response.put("timestamp", System.currentTimeMillis());
                ctx.json(response);

            } catch (Exception e) {
                logger.error("Failed to import user configuration", e);
                ctx.status(500).json(Map.of(
                    "error", "Failed to import user configuration",
                    "message", ErrorMessages.forClient(e)
                ));
            }
        });
    }
}
