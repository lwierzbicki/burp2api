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
 * Request and response body search over the FTS5 indexes, with a LIKE fallback.
 * Extracted verbatim from {@link DatabaseService}, which keeps the public entry points
 * and owns the connections; everything here reaches them through {@code db}.
 */
final class BodySearchQueries {
    private static final Logger logger = LoggerFactory.getLogger(BodySearchQueries.class);

    private final DatabaseService db;

    BodySearchQueries(DatabaseService db) {
        this.db = db;
    }

    List<Map<String, Object>> searchRequestBodies(String searchQuery, int limit, int offset) {
        // Check if request FTS is available
        try {
            if (!db.schemaCheck(db.schemaManager::isRequestFTS5SearchAvailable)) {
                logger.warn("Request FTS5 not available, falling back to LIKE search");
                return searchRequestBodiesLike(searchQuery, limit, offset);
            }
        } catch (SQLException e) {
            logger.warn("Error checking request FTS5 availability, falling back to LIKE search: {}", e.getMessage());
            return searchRequestBodiesLike(searchQuery, limit, offset);
        }
        
        // Resolve each hit back to the public proxy_traffic.id space (#28) via the
        // exact link recorded at capture time (schema v14). A NULL means the hit
        // has no replayable counterpart (Repeater traffic, or a pre-v14 row whose
        // content_hash mapping was ambiguous and left unlinked by the backfill).
        String sql = "SELECT tm.*, tr.headers as request_headers, tr.body as request_body, " +
                    "tres.status_code, tres.headers as response_headers, tres.body as response_body, " +
                    "tm.proxy_traffic_id AS proxy_traffic_id " +
                    "FROM request_index ri " +
                    "JOIN traffic_meta tm ON ri.traffic_meta_id = tm.id " +
                    "LEFT JOIN traffic_requests tr ON tm.id = tr.traffic_meta_id " +
                    "LEFT JOIN traffic_responses tres ON tm.id = tres.traffic_meta_id " +
                    "WHERE request_index MATCH ? " +
                    "ORDER BY tm.timestamp DESC " +
                    "LIMIT ? OFFSET ?";
        
        List<Map<String, Object>> results = new ArrayList<>();
        
        try (DatabaseService.ReadLease lease = db.new ReadLease();
             PreparedStatement stmt = lease.conn.prepareStatement(sql)) {
            stmt.setString(1, searchQuery);
            stmt.setInt(2, limit);
            stmt.setInt(3, offset);

            try (ResultSet rs = stmt.executeQuery()) {
                while (rs.next()) {
                    Map<String, Object> record = new HashMap<>();
                    // `id` carries the public proxy_traffic.id so a hit can be
                    // handed straight to /proxy/replay; `traffic_meta_id` keeps the
                    // internal id visible, and `replayable` flags a hit that has no
                    // proxy_traffic counterpart (reconstruct via /proxy/send) (#28).
                    long resolvedId = rs.getLong("proxy_traffic_id");
                    boolean replayable = !rs.wasNull();
                    record.put("id", replayable ? resolvedId : null);
                    record.put("traffic_meta_id", rs.getLong("id"));
                    record.put("replayable", replayable);
                    record.put("timestamp", rs.getTimestamp("timestamp"));
                    record.put("method", rs.getString("method"));
                    record.put("url", rs.getString("url"));
                    record.put("host", rs.getString("host"));
                    record.put("session_tag", rs.getString("session_tag"));
                    record.put("tool_source", rs.getString("tool_source"));
                    record.put("tags", rs.getString("tags"));
                    record.put("comment", rs.getString("comment"));
                    record.put("replayed_from", rs.getLong("replayed_from"));
                    record.put("request_headers", rs.getString("request_headers"));
                    record.put("request_body", rs.getString("request_body"));
                    record.put("status_code", rs.getObject("status_code"));
                    record.put("response_headers", rs.getString("response_headers"));
                    record.put("response_body", rs.getString("response_body"));
                    results.add(record);
                }
            }
        } catch (SQLException e) {
            logger.error("Failed to search request bodies with FTS5: {}", e.getMessage());
            return searchRequestBodiesLike(searchQuery, limit, offset);
        }
        
        return results;
    }

    /**
     * Fallback search for request bodies using LIKE.
     */
    List<Map<String, Object>> searchRequestBodiesLike(String searchQuery, int limit, int offset) {
        // Same public-id resolution as the FTS path (#28).
        String sql = "SELECT tm.*, tr.headers as request_headers, tr.body as request_body, " +
                    "tres.status_code, tres.headers as response_headers, tres.body as response_body, " +
                    "tm.proxy_traffic_id AS proxy_traffic_id " +
                    "FROM traffic_meta tm " +
                    "LEFT JOIN traffic_requests tr ON tm.id = tr.traffic_meta_id " +
                    "LEFT JOIN traffic_responses tres ON tm.id = tres.traffic_meta_id " +
                    "WHERE tr.body LIKE ? " +
                    "ORDER BY tm.timestamp DESC " +
                    "LIMIT ? OFFSET ?";
        
        List<Map<String, Object>> results = new ArrayList<>();
        
        try (DatabaseService.ReadLease lease = db.new ReadLease();
             PreparedStatement stmt = lease.conn.prepareStatement(sql)) {
            stmt.setString(1, "%" + searchQuery + "%");
            stmt.setInt(2, limit);
            stmt.setInt(3, offset);

            try (ResultSet rs = stmt.executeQuery()) {
                while (rs.next()) {
                    Map<String, Object> record = new HashMap<>();
                    // Same public-id resolution as the FTS path (#28).
                    long resolvedId = rs.getLong("proxy_traffic_id");
                    boolean replayable = !rs.wasNull();
                    record.put("id", replayable ? resolvedId : null);
                    record.put("traffic_meta_id", rs.getLong("id"));
                    record.put("replayable", replayable);
                    record.put("timestamp", rs.getTimestamp("timestamp"));
                    record.put("method", rs.getString("method"));
                    record.put("url", rs.getString("url"));
                    record.put("host", rs.getString("host"));
                    record.put("session_tag", rs.getString("session_tag"));
                    record.put("tool_source", rs.getString("tool_source"));
                    record.put("tags", rs.getString("tags"));
                    record.put("comment", rs.getString("comment"));
                    record.put("replayed_from", rs.getLong("replayed_from"));
                    record.put("request_headers", rs.getString("request_headers"));
                    record.put("request_body", rs.getString("request_body"));
                    record.put("status_code", rs.getObject("status_code"));
                    record.put("response_headers", rs.getString("response_headers"));
                    record.put("response_body", rs.getString("response_body"));
                    results.add(record);
                }
            }
        } catch (SQLException e) {
            logger.error("Failed to search request bodies with LIKE: {}", e.getMessage());
        }

        return results;
    }

    List<Map<String, Object>> searchResponseBodies(String searchQuery, int limit, int offset) {
        // Check if response FTS is available (response_index).
        try {
            if (!db.schemaCheck(db.schemaManager::isFTS5SearchAvailable)) {
                logger.warn("Response FTS5 not available, falling back to LIKE search");
                return searchResponseBodiesLike(searchQuery, limit, offset);
            }
        } catch (SQLException e) {
            logger.warn("Error checking response FTS5 availability, falling back to LIKE search: {}", e.getMessage());
            return searchResponseBodiesLike(searchQuery, limit, offset);
        }

        String sql = "SELECT tm.*, tr.headers as request_headers, tr.body as request_body, " +
                    "tres.status_code, tres.headers as response_headers, tres.body as response_body, " +
                    "tm.proxy_traffic_id AS proxy_traffic_id " +
                    "FROM response_index ridx " +
                    "JOIN traffic_meta tm ON ridx.traffic_meta_id = tm.id " +
                    "LEFT JOIN traffic_requests tr ON tm.id = tr.traffic_meta_id " +
                    "LEFT JOIN traffic_responses tres ON tm.id = tres.traffic_meta_id " +
                    "WHERE response_index MATCH ? " +
                    "ORDER BY tm.timestamp DESC " +
                    "LIMIT ? OFFSET ?";

        List<Map<String, Object>> results = new ArrayList<>();

        try (DatabaseService.ReadLease lease = db.new ReadLease();
             PreparedStatement stmt = lease.conn.prepareStatement(sql)) {
            stmt.setString(1, searchQuery);
            stmt.setInt(2, limit);
            stmt.setInt(3, offset);

            try (ResultSet rs = stmt.executeQuery()) {
                while (rs.next()) {
                    results.add(mapBodySearchRow(rs));
                }
            }
        } catch (SQLException e) {
            logger.error("Failed to search response bodies with FTS5: {}", e.getMessage());
            return searchResponseBodiesLike(searchQuery, limit, offset);
        }

        return results;
    }

    /**
     * Fallback search for response bodies using LIKE.
     */
    List<Map<String, Object>> searchResponseBodiesLike(String searchQuery, int limit, int offset) {
        String sql = "SELECT tm.*, tr.headers as request_headers, tr.body as request_body, " +
                    "tres.status_code, tres.headers as response_headers, tres.body as response_body, " +
                    "tm.proxy_traffic_id AS proxy_traffic_id " +
                    "FROM traffic_meta tm " +
                    "LEFT JOIN traffic_requests tr ON tm.id = tr.traffic_meta_id " +
                    "LEFT JOIN traffic_responses tres ON tm.id = tres.traffic_meta_id " +
                    "WHERE tres.body LIKE ? " +
                    "ORDER BY tm.timestamp DESC " +
                    "LIMIT ? OFFSET ?";

        List<Map<String, Object>> results = new ArrayList<>();

        try (DatabaseService.ReadLease lease = db.new ReadLease();
             PreparedStatement stmt = lease.conn.prepareStatement(sql)) {
            stmt.setString(1, "%" + searchQuery + "%");
            stmt.setInt(2, limit);
            stmt.setInt(3, offset);

            try (ResultSet rs = stmt.executeQuery()) {
                while (rs.next()) {
                    results.add(mapBodySearchRow(rs));
                }
            }
        } catch (SQLException e) {
            logger.error("Failed to search response bodies with LIKE: {}", e.getMessage());
        }

        return results;
    }

    /**
     * Build the result record shared by the request/response body search paths,
     * resolving each hit back to the public {@code proxy_traffic.id} space (#28).
     * A NULL {@code proxy_traffic_id} means the hit has no replayable counterpart
     * (Repeater traffic, or a pre-v14 row the backfill left unlinked); {@code id}
     * is then null and callers reconstruct via {@code /proxy/send}.
     */
    Map<String, Object> mapBodySearchRow(ResultSet rs) throws SQLException {
        Map<String, Object> record = new HashMap<>();
        long resolvedId = rs.getLong("proxy_traffic_id");
        boolean replayable = !rs.wasNull();
        record.put("id", replayable ? resolvedId : null);
        record.put("traffic_meta_id", rs.getLong("id"));
        record.put("replayable", replayable);
        record.put("timestamp", rs.getTimestamp("timestamp"));
        record.put("method", rs.getString("method"));
        record.put("url", rs.getString("url"));
        record.put("host", rs.getString("host"));
        record.put("session_tag", rs.getString("session_tag"));
        record.put("tool_source", rs.getString("tool_source"));
        record.put("tags", rs.getString("tags"));
        record.put("comment", rs.getString("comment"));
        record.put("replayed_from", rs.getLong("replayed_from"));
        record.put("request_headers", rs.getString("request_headers"));
        record.put("request_body", rs.getString("request_body"));
        record.put("status_code", rs.getObject("status_code"));
        record.put("response_headers", rs.getString("response_headers"));
        record.put("response_body", rs.getString("response_body"));
        return record;
    }
}
