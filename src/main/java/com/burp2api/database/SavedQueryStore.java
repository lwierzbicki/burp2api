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
 * Saved search presets (save, load, list, delete).
 * Extracted verbatim from {@link DatabaseService}, which keeps the public entry points
 * and owns the connections; everything here reaches them through {@code db}.
 */
final class SavedQueryStore {
    private static final Logger logger = LoggerFactory.getLogger(SavedQueryStore.class);

    private final DatabaseService db;

    SavedQueryStore(DatabaseService db) {
        this.db = db;
    }

    long saveQuery(String name, String description, String queryParamsJson, String sessionTag) {
        logger.info("Attempting to save query: name='{}', description='{}', sessionTag='{}'", name, description, sessionTag);
        
        // Add timestamp to make name unique for test queries
        if (name.startsWith("test_")) {
            name = name + "_" + System.currentTimeMillis() + "_" + (int)(Math.random() * 10000);
        }
        
        // Check schema availability like listSavedQueries does
        try {
            boolean available = db.schemaCheck(db.schemaManager::isSavedQueriesAvailable);
            logger.info("Schema check result: saved_queries available = {}", available);
            if (!available) {
                logger.error("Saved queries feature not available - but table exists!");
                // Continue anyway since we know table exists
            }
        } catch (SQLException e) {
            logger.error("Schema availability check failed: {}", e.getMessage(), e);
            // Continue anyway
        }
        
        String sql = "INSERT INTO saved_queries (name, description, query_params, session_tag) VALUES (?, ?, ?, ?)";
        
        logger.info("About to execute SQL: {} with name='{}', description='{}', queryParamsJson='{}', sessionTag='{}'", 
                   sql, name, description, queryParamsJson, sessionTag);
        
        // Isolate INSERT + last_insert_rowid() on a leased write connection so the
        // id read is this insert's own and no shared autocommit state is mutated
        // (see storeRequest / #37). A pooled write connection is already in
        // autocommit mode; the explicit set keeps the degraded-fallback path
        // (shared connection) in the same mode this method has always assumed.
        try {
            try (DatabaseService.WriteLease lease = db.new WriteLease()) {
                Connection conn = lease.conn;
                conn.setAutoCommit(true);

                // First insert the record
                try (PreparedStatement stmt = conn.prepareStatement(sql)) {
                    stmt.setString(1, name);
                    stmt.setString(2, description);
                    stmt.setString(3, queryParamsJson);
                    stmt.setString(4, sessionTag);

                    logger.info("Executing prepared statement...");

                    int rowsInserted = stmt.executeUpdate();
                    logger.info("Rows inserted: {}", rowsInserted);

                    if (rowsInserted > 0) {
                        // Get the last inserted row ID using SQLite specific function
                        try (PreparedStatement idStmt = conn.prepareStatement("SELECT last_insert_rowid()")) {
                            try (ResultSet rs = idStmt.executeQuery()) {
                                if (rs.next()) {
                                    long queryId = rs.getLong(1);
                                    logger.info("Saved query '{}' with ID: {}", name, queryId);
                                    return queryId;
                                }
                            }
                        }
                    } else {
                        logger.warn("No rows inserted for query '{}'", name);
                    }
                }
            }
        } catch (SQLException e) {
            logger.error("Failed to save query '{}': {} (SQL State: {}, Error Code: {})", 
                        name, e.getMessage(), e.getSQLState(), e.getErrorCode());
            logger.error("Full SQL Exception:", e);
            // Check if it's a unique constraint violation
            if (e.getMessage().contains("UNIQUE constraint failed")) {
                logger.info("Query name '{}' already exists, trying with new timestamp", name);
                // Try again with a more unique name
                String newName = name + "_retry_" + System.currentTimeMillis();
                return saveQuery(newName, description, queryParamsJson, sessionTag);
            }
        } catch (Exception e) {
            logger.error("Unexpected error saving query '{}': {}", name, e.getMessage(), e);
        }
        
        return -1;
    }

    Map<String, Object> loadQuery(String name) {
        try {
            if (!db.schemaCheck(db.schemaManager::isSavedQueriesAvailable)) {
                logger.warn("Saved queries feature not available in current schema version");
                return null;
            }
        } catch (SQLException e) {
            logger.warn("Error checking saved queries availability: {}", e.getMessage());
            return null;
        }
        
        String sql = "SELECT * FROM saved_queries WHERE name = ?";
        
        try (DatabaseService.ReadLease lease = db.new ReadLease();
             PreparedStatement stmt = lease.conn.prepareStatement(sql)) {
            stmt.setString(1, name);
            
            try (ResultSet rs = stmt.executeQuery()) {
                if (rs.next()) {
                    Map<String, Object> query = new HashMap<>();
                    query.put("id", rs.getLong("id"));
                    query.put("name", rs.getString("name"));
                    query.put("description", rs.getString("description"));
                    query.put("query_params", rs.getString("query_params"));
                    query.put("created_at", rs.getTimestamp("created_at"));
                    query.put("updated_at", rs.getTimestamp("updated_at"));
                    query.put("session_tag", rs.getString("session_tag"));
                    return query;
                }
            }
        } catch (SQLException e) {
            logger.error("Failed to load query '{}': {}", name, e.getMessage());
        }
        
        return null;
    }

    List<Map<String, Object>> listSavedQueries(String sessionTag) {
        try {
            if (!db.schemaCheck(db.schemaManager::isSavedQueriesAvailable)) {
                logger.warn("Saved queries feature not available in current schema version");
                return new ArrayList<>();
            }
        } catch (SQLException e) {
            logger.warn("Error checking saved queries availability: {}", e.getMessage());
            return new ArrayList<>();
        }
        
        String sql = "SELECT * FROM saved_queries";
        if (sessionTag != null) {
            sql += " WHERE session_tag = ?";
        }
        sql += " ORDER BY updated_at DESC";
        
        List<Map<String, Object>> queries = new ArrayList<>();
        
        try (DatabaseService.ReadLease lease = db.new ReadLease();
             PreparedStatement stmt = lease.conn.prepareStatement(sql)) {
            if (sessionTag != null) {
                stmt.setString(1, sessionTag);
            }
            
            try (ResultSet rs = stmt.executeQuery()) {
                while (rs.next()) {
                    Map<String, Object> query = new HashMap<>();
                    query.put("id", rs.getLong("id"));
                    query.put("name", rs.getString("name"));
                    query.put("description", rs.getString("description"));
                    query.put("query_params", rs.getString("query_params"));
                    query.put("created_at", rs.getTimestamp("created_at"));
                    query.put("updated_at", rs.getTimestamp("updated_at"));
                    query.put("session_tag", rs.getString("session_tag"));
                    queries.add(query);
                }
            }
        } catch (SQLException e) {
            logger.error("Failed to list saved queries: {}", e.getMessage());
        }
        
        return queries;
    }

    boolean deleteSavedQuery(String name) {
        try {
            if (!db.schemaCheck(db.schemaManager::isSavedQueriesAvailable)) {
                logger.warn("Saved queries feature not available in current schema version");
                return false;
            }
        } catch (SQLException e) {
            logger.warn("Error checking saved queries availability: {}", e.getMessage());
            return false;
        }
        
        String sql = "DELETE FROM saved_queries WHERE name = ?";

        try (DatabaseService.WriteLease lease = db.new WriteLease();
             PreparedStatement stmt = lease.conn.prepareStatement(sql)) {
            stmt.setString(1, name);

            int rowsDeleted = stmt.executeUpdate();
            if (rowsDeleted > 0) {
                logger.info("Deleted saved query: {}", name);
                return true;
            } else {
                logger.warn("No saved query found with name: {}", name);
                return false;
            }
        } catch (SQLException e) {
            logger.error("Failed to delete saved query '{}': {}", name, e.getMessage());
            return false;
        }
    }
}
