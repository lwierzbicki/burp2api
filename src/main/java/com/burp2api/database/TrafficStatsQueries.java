package com.burp2api.database;

import burp.api.montoya.proxy.http.InterceptedRequest;
import burp.api.montoya.proxy.http.InterceptedResponse;
import burp.api.montoya.MontoyaApi;
import com.burp2api.config.ApiConfig;
import com.burp2api.database.schema.SchemaManager;
import com.burp2api.logging.TrafficSource;
import com.burp2api.utils.RawCapture;
import com.burp2api.utils.StoredText;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.Savepoint;
import java.sql.SQLException;
import java.sql.Statement;
import java.sql.Timestamp;
import java.sql.Types;
import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.time.format.DateTimeParseException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.locks.ReentrantLock;
import java.security.MessageDigest;
import java.nio.charset.StandardCharsets;

/**
 * Read-only traffic statistics, timeline and database performance metrics.
 * Extracted verbatim from {@link DatabaseService}, which keeps the public entry points
 * and owns the connections; everything here reaches them through {@code db}.
 */
final class TrafficStatsQueries {
    private static final Logger logger = LoggerFactory.getLogger(TrafficStatsQueries.class);

    private final DatabaseService db;

    TrafficStatsQueries(DatabaseService db) {
        this.db = db;
    }

    Map<String, Object> getTrafficStats(Map<String, String> searchParams) {
        if (db.shutdown.get()) {
            return new HashMap<>();
        }
        
        Connection conn = db.acquireReadConnection();
        if (conn == null) {
            logger.error("Database connection is null in getTrafficStats, returning empty stats");
            return new HashMap<>();
        }
        
        Map<String, Object> stats = new HashMap<>();

        logger.debug("getTrafficStats called with params: {}", searchParams);

        try {
            // Build base WHERE clause from search parameters
            StringBuilder whereClause = new StringBuilder("WHERE 1=1");
            List<Object> parameters = new ArrayList<>();
            
            // Handle host filtering (single or multiple)
            db.addHostFiltering(whereClause, parameters, searchParams, false);
            if (searchParams.containsKey("method")) {
                whereClause.append(" AND method = ?");
                parameters.add(searchParams.get("method"));
            }
            if (searchParams.containsKey("session_tag")) {
                whereClause.append(" AND session_tag = ?");
                parameters.add(searchParams.get("session_tag"));
            }
            if (searchParams.containsKey("start_time")) {
                whereClause.append(" AND timestamp >= ?");
                parameters.add(db.parseTimestamp(searchParams.get("start_time")));
            }
            if (searchParams.containsKey("end_time")) {
                whereClause.append(" AND timestamp <= ?");
                parameters.add(db.parseTimestamp(searchParams.get("end_time")));
            }
            
            // Add incremental update support with "since" parameter
            db.addTimestampFiltering(whereClause, parameters, searchParams);
            
            // Total count
            String totalSql = "SELECT COUNT(*) as total FROM proxy_traffic " + whereClause;
            try (PreparedStatement stmt = conn.prepareStatement(totalSql)) {
                for (int i = 0; i < parameters.size(); i++) {
                    stmt.setObject(i + 1, parameters.get(i));
                }
                ResultSet rs = stmt.executeQuery();
                if (rs.next()) {
                    stats.put("total_requests", rs.getLong("total"));
                }
            }
            
            // Count of requests with responses
            String completedSql = "SELECT COUNT(*) as completed FROM proxy_traffic " + 
                                whereClause + " AND status_code IS NOT NULL";
            try (PreparedStatement stmt = conn.prepareStatement(completedSql)) {
                for (int i = 0; i < parameters.size(); i++) {
                    stmt.setObject(i + 1, parameters.get(i));
                }
                ResultSet rs = stmt.executeQuery();
                if (rs.next()) {
                    stats.put("completed_requests", rs.getLong("completed"));
                }
            }
            
            // Count of orphaned requests (no response)
            String orphanedSql = "SELECT COUNT(*) as orphaned FROM proxy_traffic " + 
                                whereClause + " AND status_code IS NULL";
            try (PreparedStatement stmt = conn.prepareStatement(orphanedSql)) {
                for (int i = 0; i < parameters.size(); i++) {
                    stmt.setObject(i + 1, parameters.get(i));
                }
                ResultSet rs = stmt.executeQuery();
                if (rs.next()) {
                    stats.put("orphaned_requests", rs.getLong("orphaned"));
                }
            }
            
            // Recent orphaned requests (last 10 minutes)
            String recentOrphanedSql = "SELECT COUNT(*) as recent_orphaned FROM proxy_traffic " + 
                                     whereClause + " AND status_code IS NULL " +
                                     "AND timestamp > datetime('now', '-10 minutes')";
            try (PreparedStatement stmt = conn.prepareStatement(recentOrphanedSql)) {
                for (int i = 0; i < parameters.size(); i++) {
                    stmt.setObject(i + 1, parameters.get(i));
                }
                ResultSet rs = stmt.executeQuery();
                if (rs.next()) {
                    stats.put("recent_orphaned_requests", rs.getLong("recent_orphaned"));
                }
            }
            
            // Stats by host - support configurable limit
            String hostLimit = "";
            if (searchParams.containsKey("all_hosts") && "true".equals(searchParams.get("all_hosts"))) {
                // No limit when all_hosts=true
                hostLimit = "";
            } else if (searchParams.containsKey("host_limit")) {
                try {
                    int limit = Integer.parseInt(searchParams.get("host_limit"));
                    if (limit > 0 && limit <= 10000) { // Cap at reasonable maximum
                        hostLimit = " LIMIT " + limit;
                    } else {
                        hostLimit = " LIMIT 50"; // Default fallback
                    }
                } catch (NumberFormatException e) {
                    hostLimit = " LIMIT 50"; // Default fallback
                }
            } else {
                hostLimit = " LIMIT 50"; // Default behavior
            }
            
            String hostSql = "SELECT host, COUNT(*) as count FROM proxy_traffic " + 
                           whereClause + " GROUP BY host ORDER BY count DESC" + hostLimit;
            try (PreparedStatement stmt = conn.prepareStatement(hostSql)) {
                for (int i = 0; i < parameters.size(); i++) {
                    stmt.setObject(i + 1, parameters.get(i));
                }
                ResultSet rs = stmt.executeQuery();
                List<Map<String, Object>> hostStats = new ArrayList<>();
                while (rs.next()) {
                    Map<String, Object> hostStat = new HashMap<>();
                    hostStat.put("host", rs.getString("host"));
                    hostStat.put("count", rs.getLong("count"));
                    hostStats.add(hostStat);
                }
                stats.put("by_host", hostStats);
            }
            
            // Stats by method
            String methodSql = "SELECT method, COUNT(*) as count FROM proxy_traffic " + 
                             whereClause + " GROUP BY method ORDER BY count DESC";
            try (PreparedStatement stmt = conn.prepareStatement(methodSql)) {
                for (int i = 0; i < parameters.size(); i++) {
                    stmt.setObject(i + 1, parameters.get(i));
                }
                ResultSet rs = stmt.executeQuery();
                List<Map<String, Object>> methodStats = new ArrayList<>();
                while (rs.next()) {
                    Map<String, Object> methodStat = new HashMap<>();
                    methodStat.put("method", rs.getString("method"));
                    methodStat.put("count", rs.getLong("count"));
                    methodStats.add(methodStat);
                }
                stats.put("by_method", methodStats);
            }
            
            // Stats by status code
            String statusSql = "SELECT status_code, COUNT(*) as count FROM proxy_traffic " + 
                             whereClause + " AND status_code IS NOT NULL GROUP BY status_code ORDER BY count DESC";
            try (PreparedStatement stmt = conn.prepareStatement(statusSql)) {
                for (int i = 0; i < parameters.size(); i++) {
                    stmt.setObject(i + 1, parameters.get(i));
                }
                ResultSet rs = stmt.executeQuery();
                List<Map<String, Object>> statusStats = new ArrayList<>();
                while (rs.next()) {
                    Map<String, Object> statusStat = new HashMap<>();
                    statusStat.put("status_code", rs.getInt("status_code"));
                    statusStat.put("count", rs.getLong("count"));
                    statusStats.add(statusStat);
                }
                stats.put("by_status_code", statusStats);
            }
            
            // Stats by session tag
            String sessionSql = "SELECT session_tag, COUNT(*) as count FROM proxy_traffic " + 
                              whereClause + " GROUP BY session_tag ORDER BY count DESC LIMIT 20";
            try (PreparedStatement stmt = conn.prepareStatement(sessionSql)) {
                for (int i = 0; i < parameters.size(); i++) {
                    stmt.setObject(i + 1, parameters.get(i));
                }
                ResultSet rs = stmt.executeQuery();
                List<Map<String, Object>> sessionStats = new ArrayList<>();
                while (rs.next()) {
                    Map<String, Object> sessionStat = new HashMap<>();
                    sessionStat.put("session_tag", rs.getString("session_tag"));
                    sessionStat.put("count", rs.getLong("count"));
                    sessionStats.add(sessionStat);
                }
                stats.put("by_session_tag", sessionStats);
            }
            
        } catch (SQLException e) {
            logger.error("CRITICAL: Failed to get traffic statistics - SQL Error: {}", e.getMessage(), e);
            stats.put("error", "Database query failed: " + e.getMessage());
        } catch (Exception e) {
            logger.error("CRITICAL: Unexpected error in getTrafficStats: {}", e.getMessage(), e);
            stats.put("error", "Unexpected error: " + e.getMessage());
        } finally {
            db.releaseReadConnection(conn);
        }
        
        return stats;
    }

    Map<String, Object> getTrafficStatsBySource() {
        if (db.shutdown.get()) {
            return new HashMap<>();
        }
        
        Connection conn = db.acquireReadConnection();
        if (conn == null) {
            logger.error("Database connection is null in getTrafficStatsBySource, returning empty stats");
            return new HashMap<>();
        }
        
        Map<String, Object> stats = new HashMap<>();
        
        try {
            // Total count by traffic source
            String sourceSql = "SELECT traffic_source, COUNT(*) as count FROM proxy_traffic " +
                             "GROUP BY traffic_source ORDER BY count DESC";
            
            try (PreparedStatement stmt = conn.prepareStatement(sourceSql)) {
                ResultSet rs = stmt.executeQuery();
                List<Map<String, Object>> sourceStats = new ArrayList<>();
                while (rs.next()) {
                    Map<String, Object> sourceStat = new HashMap<>();
                    sourceStat.put("source", rs.getString("traffic_source"));
                    sourceStat.put("count", rs.getLong("count"));
                    sourceStats.add(sourceStat);
                }
                stats.put("by_source", sourceStats);
            }
            
            // Success rates by source
            String successRateSql = "SELECT traffic_source, " +
                                  "COUNT(*) as total_requests, " +
                                  "COUNT(CASE WHEN status_code IS NOT NULL THEN 1 END) as completed_requests, " +
                                  "COUNT(CASE WHEN status_code >= 200 AND status_code < 300 THEN 1 END) as success_requests, " +
                                  "COUNT(CASE WHEN status_code >= 400 THEN 1 END) as error_requests " +
                                  "FROM proxy_traffic GROUP BY traffic_source ORDER BY total_requests DESC";
            
            try (PreparedStatement stmt = conn.prepareStatement(successRateSql)) {
                ResultSet rs = stmt.executeQuery();
                List<Map<String, Object>> successRateStats = new ArrayList<>();
                while (rs.next()) {
                    Map<String, Object> rateStat = new HashMap<>();
                    long totalRequests = rs.getLong("total_requests");
                    long completedRequests = rs.getLong("completed_requests");
                    long successRequests = rs.getLong("success_requests");
                    long errorRequests = rs.getLong("error_requests");
                    
                    rateStat.put("source", rs.getString("traffic_source"));
                    rateStat.put("total_requests", totalRequests);
                    rateStat.put("completed_requests", completedRequests);
                    rateStat.put("success_requests", successRequests);
                    rateStat.put("error_requests", errorRequests);
                    
                    // Calculate percentages
                    if (totalRequests > 0) {
                        rateStat.put("completion_rate", Math.round((completedRequests * 100.0) / totalRequests));
                    } else {
                        rateStat.put("completion_rate", 0);
                    }
                    
                    if (completedRequests > 0) {
                        rateStat.put("success_rate", Math.round((successRequests * 100.0) / completedRequests));
                        rateStat.put("error_rate", Math.round((errorRequests * 100.0) / completedRequests));
                    } else {
                        rateStat.put("success_rate", 0);
                        rateStat.put("error_rate", 0);
                    }
                    
                    successRateStats.add(rateStat);
                }
                stats.put("success_rates_by_source", successRateStats);
            }
            
            // Recent activity by source (last 24 hours)
            String recentSql = "SELECT traffic_source, COUNT(*) as recent_count " +
                             "FROM proxy_traffic WHERE timestamp > datetime('now', '-24 hours') " +
                             "GROUP BY traffic_source ORDER BY recent_count DESC";
            
            try (PreparedStatement stmt = conn.prepareStatement(recentSql)) {
                ResultSet rs = stmt.executeQuery();
                List<Map<String, Object>> recentStats = new ArrayList<>();
                while (rs.next()) {
                    Map<String, Object> recentStat = new HashMap<>();
                    recentStat.put("source", rs.getString("traffic_source"));
                    recentStat.put("recent_count", rs.getLong("recent_count"));
                    recentStats.add(recentStat);
                }
                stats.put("recent_activity_by_source", recentStats);
            }
            
            // Overall summary
            String totalSql = "SELECT COUNT(*) as total_records FROM proxy_traffic";
            try (PreparedStatement stmt = conn.prepareStatement(totalSql)) {
                ResultSet rs = stmt.executeQuery();
                if (rs.next()) {
                    stats.put("total_records", rs.getLong("total_records"));
                }
            }
            
        } catch (SQLException e) {
            logger.error("Failed to get traffic statistics by source", e);
        } finally {
            db.releaseReadConnection(conn);
        }
        
        return stats;
    }

    List<Map<String, Object>> getTrafficTimeline(Map<String, String> searchParams, String interval) {
        if (db.shutdown.get() || db.connection == null) {
            return new ArrayList<>();
        }
        
        // Since we need to parse response headers to get actual request dates,
        // we'll fetch the data and process it in Java rather than SQL
        Map<String, Map<String, Long>> timelineMap = new HashMap<>();
        
        try {
            // Build WHERE clause for initial filtering
            StringBuilder whereClause = new StringBuilder("WHERE 1=1");
            List<Object> parameters = new ArrayList<>();
            
            // Handle host filtering (single or multiple)
            db.addHostFiltering(whereClause, parameters, searchParams, false);
            if (searchParams.containsKey("method")) {
                whereClause.append(" AND method = ?");
                parameters.add(searchParams.get("method"));
            }
            if (searchParams.containsKey("session_tag")) {
                whereClause.append(" AND session_tag = ?");
                parameters.add(searchParams.get("session_tag"));
            }
            // Note: start_time/end_time filtering will be done after parsing response headers
            
            String sql = "SELECT id, status_code, response_headers " +
                        "FROM proxy_traffic " + whereClause + 
                        " AND response_headers IS NOT NULL";
            
            try (DatabaseService.ReadLease lease = db.new ReadLease();
                 PreparedStatement stmt = lease.conn.prepareStatement(sql)) {
                for (int i = 0; i < parameters.size(); i++) {
                    stmt.setObject(i + 1, parameters.get(i));
                }
                
                ResultSet rs = stmt.executeQuery();
                while (rs.next()) {
                    String responseHeaders = rs.getString("response_headers");
                    int statusCode = rs.getInt("status_code");
                    
                    // Extract Date header from response headers
                    String actualRequestDate = extractDateFromHeaders(responseHeaders);
                    if (actualRequestDate != null) {
                        // Apply time range filtering if specified
                        if (searchParams.containsKey("start_time") || searchParams.containsKey("end_time")) {
                            try {
                                java.time.LocalDateTime requestDateTime = parseHttpDate(actualRequestDate);
                                if (requestDateTime != null) {
                                    if (searchParams.containsKey("start_time")) {
                                        java.time.LocalDateTime startTime = java.time.LocalDateTime.parse(searchParams.get("start_time").replace("T", " "), 
                                            java.time.format.DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss"));
                                        if (requestDateTime.isBefore(startTime)) continue;
                                    }
                                    if (searchParams.containsKey("end_time")) {
                                        java.time.LocalDateTime endTime = java.time.LocalDateTime.parse(searchParams.get("end_time").replace("T", " "), 
                                            java.time.format.DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss"));
                                        if (requestDateTime.isAfter(endTime)) continue;
                                    }
                                }
                            } catch (Exception e) {
                                logger.debug("Failed to parse date for filtering: {}", actualRequestDate);
                                continue;
                            }
                        }
                        
                        String timePeriod = formatDateForInterval(actualRequestDate, interval);
                        if (timePeriod != null) {
                            timelineMap.computeIfAbsent(timePeriod, k -> {
                                Map<String, Long> counts = new HashMap<>();
                                counts.put("total", 0L);
                                counts.put("success", 0L);
                                counts.put("error", 0L);
                                return counts;
                            });
                            
                            Map<String, Long> counts = timelineMap.get(timePeriod);
                            counts.put("total", counts.get("total") + 1);
                            
                            if (statusCode >= 200 && statusCode < 300) {
                                counts.put("success", counts.get("success") + 1);
                            } else if (statusCode >= 400) {
                                counts.put("error", counts.get("error") + 1);
                            }
                        }
                    }
                }
            }
            
        } catch (SQLException e) {
            logger.error("Failed to get traffic timeline", e);
        }
        
        // Convert map to sorted list
        List<Map<String, Object>> timeline = new ArrayList<>();
        timelineMap.entrySet().stream()
            .sorted(Map.Entry.comparingByKey())
            .forEach(entry -> {
                Map<String, Object> timePoint = new HashMap<>();
                timePoint.put("time_period", entry.getKey());
                timePoint.put("total_count", entry.getValue().get("total"));
                timePoint.put("success_count", entry.getValue().get("success"));
                timePoint.put("error_count", entry.getValue().get("error"));
                timeline.add(timePoint);
            });
        
        return timeline;
    }

    /**
     * Extracts the Date header from HTTP response headers.
     */
    String extractDateFromHeaders(String responseHeaders) {
        if (responseHeaders == null || responseHeaders.isEmpty()) {
            return null;
        }
        
        // Remove array brackets if present
        String headers = responseHeaders;
        if (headers.startsWith("[") && headers.endsWith("]")) {
            headers = headers.substring(1, headers.length() - 1);
        }
        
        // Look for Date: header using regex to handle the comma-separated format properly
        java.util.regex.Pattern datePattern = java.util.regex.Pattern.compile("Date:\\s*([^,]+(?:,\\s*\\d{2}\\s+\\w{3}\\s+\\d{4}\\s+[^,]+GMT))", java.util.regex.Pattern.CASE_INSENSITIVE);
        java.util.regex.Matcher matcher = datePattern.matcher(headers);
        if (matcher.find()) {
            return matcher.group(1).trim();
        }
        
        return null;
    }

    /**
     * Parses HTTP date format to LocalDateTime.
     */
    java.time.LocalDateTime parseHttpDate(String httpDate) {
        try {
            // HTTP dates are in GMT/UTC format like "Fri, 30 May 2025 19:32:36 GMT"
            java.time.format.DateTimeFormatter formatter = java.time.format.DateTimeFormatter.ofPattern("EEE, dd MMM yyyy HH:mm:ss zzz", java.util.Locale.ENGLISH);
            java.time.ZonedDateTime zonedDateTime = java.time.ZonedDateTime.parse(httpDate, formatter);
            return zonedDateTime.toLocalDateTime();
        } catch (Exception e) {
            logger.debug("Failed to parse HTTP date: {}", httpDate);
            return null;
        }
    }

    /**
     * Formats a date string according to the specified interval.
     */
    String formatDateForInterval(String httpDate, String interval) {
        try {
            java.time.LocalDateTime dateTime = parseHttpDate(httpDate);
            if (dateTime == null) return null;
            
            switch (interval.toLowerCase()) {
                case "minute":
                    return dateTime.format(java.time.format.DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm"));
                case "hour":
                    return dateTime.format(java.time.format.DateTimeFormatter.ofPattern("yyyy-MM-dd HH"));
                case "day":
                    return dateTime.format(java.time.format.DateTimeFormatter.ofPattern("yyyy-MM-dd"));
                default:
                    return dateTime.format(java.time.format.DateTimeFormatter.ofPattern("yyyy-MM-dd HH"));
            }
        } catch (Exception e) {
            logger.debug("Failed to format date for interval: {}", httpDate);
            return null;
        }
    }

    Map<String, Object> getDatabasePerformanceMetrics() {
        if (db.shutdown.get() || db.connection == null) {
            return new HashMap<>();
        }
        
        Map<String, Object> metrics = new HashMap<>();
        
        try (DatabaseService.ReadLease lease = db.new ReadLease();
             Statement stmt = lease.conn.createStatement()) {
            // Basic database info
            Map<String, Object> dbInfo = new HashMap<>();
            
            try (ResultSet rs = stmt.executeQuery("PRAGMA database_list")) {
                while (rs.next()) {
                    dbInfo.put("name", rs.getString("name"));
                    dbInfo.put("file", rs.getString("file"));
                }
            }
            
            // Page and cache statistics
            Map<String, Object> cacheStats = new HashMap<>();
            cacheStats.put("page_count", getPragmaValue(stmt, "PRAGMA page_count"));
            cacheStats.put("freelist_count", getPragmaValue(stmt, "PRAGMA freelist_count"));
            cacheStats.put("cache_size", getPragmaValue(stmt, "PRAGMA cache_size"));
            cacheStats.put("cache_spill", getPragmaValue(stmt, "PRAGMA cache_spill"));
            
            // Index usage
            Map<String, Object> indexStats = new HashMap<>();
            try (ResultSet rs = stmt.executeQuery("SELECT name, sql FROM sqlite_master WHERE type='index' AND sql IS NOT NULL")) {
                List<Map<String, Object>> indexes = new ArrayList<>();
                while (rs.next()) {
                    Map<String, Object> index = new HashMap<>();
                    index.put("name", rs.getString("name"));
                    index.put("sql", rs.getString("sql"));
                    indexes.add(index);
                }
                indexStats.put("indexes", indexes);
                indexStats.put("count", indexes.size());
            }
            
            // Table statistics
            Map<String, Object> tableStats = new HashMap<>();
            String[] tables = {"traffic_meta", "traffic_requests", "traffic_responses", "proxy_traffic"};
            for (String table : tables) {
                try (ResultSet rs = stmt.executeQuery("SELECT COUNT(*) FROM " + table)) {
                    if (rs.next()) {
                        tableStats.put(table + "_count", rs.getInt(1));
                    }
                } catch (SQLException e) {
                    tableStats.put(table + "_count", "N/A");
                }
            }
            
            metrics.put("database_info", dbInfo);
            metrics.put("cache_statistics", cacheStats);
            metrics.put("index_statistics", indexStats);
            metrics.put("table_statistics", tableStats);
            metrics.put("schema_version", db.schemaManager.getSchemaVersion(lease.conn));
            metrics.put("normalized_schema_available", db.schemaManager.isNormalizedSchemaAvailable(lease.conn));
            metrics.put("fts5_available", db.schemaManager.isFTS5SearchAvailable(lease.conn));
            metrics.put("collected_at", System.currentTimeMillis());
            
        } catch (SQLException e) {
            logger.error("Failed to collect database performance metrics", e);
            metrics.put("error", e.getMessage());
        }
        
        return metrics;
    }

    String getPragmaValue(Statement stmt, String pragma) {
        try (ResultSet rs = stmt.executeQuery(pragma)) {
            if (rs.next()) {
                return rs.getString(1);
            }
        } catch (SQLException e) {
            logger.debug("Failed to get pragma value for: {}", pragma);
        }
        return "unknown";
    }
}
