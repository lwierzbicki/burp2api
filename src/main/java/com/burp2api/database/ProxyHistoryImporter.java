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
 * One-off import of Burp's existing proxy history into proxy_traffic.
 * Extracted verbatim from {@link DatabaseService}, which keeps the public entry points
 * and owns the connections; everything here reaches them through {@code db}.
 */
final class ProxyHistoryImporter {
    private static final Logger logger = LoggerFactory.getLogger(ProxyHistoryImporter.class);

    private final DatabaseService db;

    ProxyHistoryImporter(DatabaseService db) {
        this.db = db;
    }

    int importExistingProxyHistory(burp.api.montoya.MontoyaApi api, String sessionTag) {
        if (db.shutdown.get() || db.connection == null) {
            logger.warn("Cannot import proxy history - database not available");
            return 0;
        }

        logger.info("Starting COMPREHENSIVE MULTI-PASS import of existing proxy history...");
        
        // OPTIMIZED STRATEGY: Faster startup with smarter import
        // Reduced passes and shorter delays for better performance on large datasets
        
        java.util.Set<String> seenContentHashes = new java.util.HashSet<>();
        int totalImported = 0;
        int totalErrors = 0;
        int pass = 1;
        
        try {
            // OPTIMIZED MULTI-PASS IMPORT (reduced for faster startup)
            while (pass <= 3) { // Reduced from 5 to 3 passes
                logger.info("📋 IMPORT PASS {}/3: Calling api.proxy().history()...", pass);
                
                java.util.List<burp.api.montoya.proxy.ProxyHttpRequestResponse> proxyHistory = api.proxy().history();
                logger.info("📋 Pass {} returned {} proxy history items", pass, proxyHistory.size());
                
                if (proxyHistory.isEmpty()) {
                    if (pass == 1) {
                        logger.error("NO PROXY HISTORY ACCESSIBLE on first pass - This indicates:");
                        logger.error("   1. Burp API buffer limitations (older history not accessible)");
                        logger.error("   2. Scope filtering excluding all historical data");
                        logger.error("   3. Project state issue preventing API access");
                        logger.error("   4. Extension loaded before proxy history populated API buffer");
                        logger.error("RECOMMENDATION: Check Burp's Proxy > HTTP History tab to verify data exists");
                        return 0;
                    } else {
                        logger.info("Pass {} returned no new data - import may be complete", pass);
                        break;
                    }
                }
                
                // Process this pass's data with batching for better performance
                int passImported = 0;
                int passDuplicates = 0;
                int passErrors = 0;
                
                // Batch processing for large datasets
                List<Map<String, Object>> batchBuffer = new ArrayList<>();
                final int BATCH_SIZE = 100; // Process in batches of 100
                
                // Check for oldest and newest timestamps in this batch
                long oldestTimestamp = Long.MAX_VALUE;
                long newestTimestamp = 0;
                
                for (burp.api.montoya.proxy.ProxyHttpRequestResponse item : proxyHistory) {
                    try {
                        // Extract request data for deduplication
                        burp.api.montoya.http.message.requests.HttpRequest request = item.finalRequest();
                        burp.api.montoya.http.message.responses.HttpResponse response = item.originalResponse();
                        
                        String method = request.method();
                        String url = request.url();
                        String host = request.httpService().host();
                        String requestHeaders = request.headers().toString();
                        String requestBody = request.bodyToString();
                        
                        // Extract response data (if available)
                        String responseHeaders = null;
                        String responseBody = null;
                        Integer statusCode = null;
                        
                        if (response != null) {
                            statusCode = (int) response.statusCode();
                            responseHeaders = response.headers().toString();
                            responseBody = response.bodyToString();
                        }
                        
                        // Generate content hash for deduplication across passes
                        String contentHash = db.generateContentHash(method, url, requestHeaders, requestBody, responseHeaders, responseBody);
                        
                        if (seenContentHashes.contains(contentHash)) {
                            passDuplicates++;
                            continue; // Skip duplicate from previous pass
                        }
                        seenContentHashes.add(contentHash);
                        
                        // Track timestamp range for this pass
                        // Note: Burp doesn't expose request timestamp directly, so we use current time
                        // This is a limitation of Burp's API
                        long currentTime = System.currentTimeMillis();
                        oldestTimestamp = Math.min(oldestTimestamp, currentTime);
                        newestTimestamp = Math.max(newestTimestamp, currentTime);
                        
                        // Add to batch buffer instead of immediate storage
                        Map<String, Object> record = new HashMap<>();
                        record.put("method", method);
                        record.put("url", url);
                        record.put("host", host);
                        record.put("requestHeaders", requestHeaders);
                        record.put("requestBody", requestBody);
                        record.put("responseHeaders", responseHeaders);
                        record.put("responseBody", responseBody);
                        record.put("statusCode", statusCode);
                        record.put("sessionTag", sessionTag + "_imported_pass" + pass);
                        
                        batchBuffer.add(record);
                        
                        // Process batch when full
                        if (batchBuffer.size() >= BATCH_SIZE) {
                            int batchImported = processBatch(batchBuffer, TrafficSource.IMPORTED);
                            passImported += batchImported;
                            totalImported += batchImported;
                            batchBuffer.clear();
                            
                            if (totalImported % 500 == 0) {
                                logger.info("📥 Imported {} total records across {} passes...", totalImported, pass);
                            }
                        }
                        
                    } catch (Exception e) {
                        passErrors++;
                        totalErrors++;
                        if (totalErrors <= 10) {
                            logger.warn("Error importing proxy history item in pass {}: {}", pass, e.getMessage());
                        }
                    }
                }
                
                // Process remaining batch records
                if (!batchBuffer.isEmpty()) {
                    int finalBatchImported = processBatch(batchBuffer, TrafficSource.IMPORTED);
                    passImported += finalBatchImported;
                    totalImported += finalBatchImported;
                    batchBuffer.clear();
                }
                
                logger.info("📋 Pass {} completed: {} new records, {} duplicates, {} errors", 
                           pass, passImported, passDuplicates, passErrors);
                
                // If we got very few new records on this pass, the API buffer may be exhausted
                if (passImported < 10 && pass > 1) {
                    logger.info("Low new record count on pass {} - API buffer likely exhausted", pass);
                    break;
                }
                
                // Optimized delays for faster startup (reduced from progressive 10s, 20s, 30s)
                if (pass < 3) {
                    int delaySeconds = pass == 1 ? 3 : 5; // Fast delays: 3s, 5s
                    logger.info("Waiting {} seconds before pass {}...", delaySeconds, pass + 1);
                    Thread.sleep(delaySeconds * 1000);
                }
                
                pass++;
            }
            
            // Final assessment
            logger.info("MULTI-PASS IMPORT SUMMARY:");
            logger.info("   Total passes attempted: {}", pass - 1);
            logger.info("   📥 Total records imported: {}", totalImported);
            logger.info("   Total duplicates skipped: {}", seenContentHashes.size() - totalImported);
            logger.info("   Total errors: {}", totalErrors);
            
            if (totalImported < 1000) {
                logger.warn("LOW TOTAL IMPORT COUNT: {} - This suggests Burp API limitations", totalImported);
                logger.warn("   Older data you see in Burp's UI may not be accessible via api.proxy().history()");
                logger.warn("   This is a known limitation of Burp's proxy history API buffer");
            } else {
                logger.info("Successfully imported substantial proxy history: {} records", totalImported);
            }
            
            // Log the import operation
            try {
                String logSql = "INSERT INTO deduplication_log " +
                              "(operation_type, records_processed, duplicates_found, duplicates_removed, session_tag) " +
                              "VALUES (?, ?, ?, ?, ?)";
                
                // Isolate the INSERT on a leased write connection (see storeRequest / #37).
                try (DatabaseService.WriteLease lease = db.new WriteLease();
                     PreparedStatement logStmt = lease.conn.prepareStatement(logSql)) {
                    logStmt.setString(1, "PROXY_HISTORY_MULTIPASS_IMPORT");
                    logStmt.setInt(2, seenContentHashes.size());
                    logStmt.setInt(3, seenContentHashes.size() - totalImported);
                    logStmt.setInt(4, 0); // We skip duplicates, don't remove them
                    logStmt.setString(5, sessionTag + "_imported_multipass");
                    logStmt.executeUpdate();
                }
            } catch (SQLException e) {
                logger.debug("Failed to log import operation", e);
            }
            
            return totalImported;
            
        } catch (Exception e) {
            logger.error("Failed to import existing proxy history", e);
            return 0;
        }
    }

    /**
     * Processes a batch of proxy records for efficient database insertion.
     * 
     * @param batch List of proxy records to process
     * @param source Traffic source for the records
     * @return Number of records successfully imported
     */
    int processBatch(List<Map<String, Object>> batch, TrafficSource source) {
        if (batch.isEmpty()) {
            return 0;
        }
        
        int imported = 0;
        // Isolate the batch INSERT on a leased write connection. The lease closes
        // (returning a pooled connection, or releasing the degraded-mode lock)
        // without ever physically closing the shared connection. (#37)
        try (DatabaseService.WriteLease lease = db.new WriteLease()) {
            Connection conn = lease.conn;
            // Use prepared statement for batch insert
            String sql = "INSERT INTO proxy_traffic (method, url, host, headers, body, " +
                        "response_headers, response_body, status_code, session_tag, traffic_source, " +
                        "timestamp) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)";

            try (PreparedStatement stmt = conn.prepareStatement(sql)) {
                for (Map<String, Object> record : batch) {
                    stmt.setString(1, (String) record.get("method"));
                    stmt.setString(2, (String) record.get("url"));
                    stmt.setString(3, (String) record.get("host"));
                    stmt.setString(4, (String) record.get("requestHeaders"));
                    stmt.setString(5, (String) record.get("requestBody"));
                    stmt.setString(6, (String) record.get("responseHeaders"));
                    stmt.setString(7, (String) record.get("responseBody"));
                    stmt.setObject(8, record.get("statusCode"));
                    stmt.setString(9, (String) record.get("sessionTag"));
                    stmt.setString(10, source.toString());
                    stmt.setTimestamp(11, new Timestamp(System.currentTimeMillis()));
                    
                    stmt.addBatch();
                }
                
                int[] results = stmt.executeBatch();
                for (int result : results) {
                    if (result > 0) {
                        imported++;
                    }
                }
            }
        } catch (SQLException e) {
            logger.error("Error processing batch of {} records", batch.size(), e);
        }

        return imported;
    }
}
