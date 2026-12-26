package com.burp2api.database;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.project.Project;
import com.burp2api.config.ApiConfig;
import com.burp2api.services.ScanTaskManager;
import com.burp2api.websocket.WebSocketManager;
import java.nio.file.Path;
import java.sql.Connection;
import java.sql.ResultSet;
import java.sql.Statement;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * Code outside {@link DatabaseService} used to write
 * {@code try (Connection c = databaseService.getConnection())}, which closes the
 * single shared connection on exit and aborts whatever another thread is running
 * on it. Callers now lease a connection whose {@code close()} only hands it back.
 */
class DatabaseServiceConnectionLeaseTest {

    @TempDir
    Path tempDir;

    private DatabaseService databaseService;

    @BeforeEach
    void setUp() {
        ApiConfig config = mock(ApiConfig.class);
        when(config.getDatabasePath()).thenReturn(tempDir.resolve("burp2api.db").toString());
        when(config.getSessionTag()).thenReturn("");
        when(config.getMaxStoredContentChars()).thenReturn(10 * 1024 * 1024);
        Project project = mock(Project.class);
        when(project.name()).thenReturn("lease-test");
        MontoyaApi api = mock(MontoyaApi.class);
        when(api.project()).thenReturn(project);
        databaseService = new DatabaseService(api, config);
        databaseService.initialize();
    }

    @AfterEach
    void tearDown() {
        if (databaseService != null) {
            databaseService.shutdown();
        }
    }

    private static int one(Connection conn) throws Exception {
        try (Statement stmt = conn.createStatement(); ResultSet rs = stmt.executeQuery("SELECT 1")) {
            rs.next();
            return rs.getInt(1);
        }
    }

    @Test
    void closingALeasedReadConnectionLeavesTheSharedConnectionOpen() throws Exception {
        Connection shared = databaseService.getConnection();
        try (Connection leased = databaseService.leaseReadConnection()) {
            assertThat(one(leased)).isEqualTo(1);
        }
        assertThat(shared.isClosed()).isFalse();
        assertThat(databaseService.getConnection()).isSameAs(shared);
    }

    @Test
    void aLeasedWriteConnectionWritesAndReleasesTheWriteLock() throws Exception {
        Connection shared = databaseService.getConnection();
        try (Connection leased = databaseService.leaseWriteConnection();
             Statement stmt = leased.createStatement()) {
            stmt.execute("CREATE TABLE lease_probe (v INTEGER)");
            stmt.execute("INSERT INTO lease_probe VALUES (7)");
        }
        assertThat(shared.isClosed()).isFalse();
        // The write lock was released: a second lease on another thread must not block.
        Thread t = new Thread(() -> {
            try (Connection again = databaseService.leaseWriteConnection()) {
                one(again);
            } catch (Exception e) {
                throw new RuntimeException(e);
            }
        });
        t.start();
        t.join(5000);
        assertThat(t.isAlive()).isFalse();
        try (Connection leased = databaseService.leaseReadConnection();
             Statement stmt = leased.createStatement();
             ResultSet rs = stmt.executeQuery("SELECT v FROM lease_probe")) {
            assertThat(rs.next()).isTrue();
            assertThat(rs.getInt(1)).isEqualTo(7);
        }
    }

    @Test
    void scanTaskManagerDoesNotCloseTheSharedConnection() throws Exception {
        Connection shared = databaseService.getConnection();

        ScanTaskManager manager = new ScanTaskManager(databaseService, new WebSocketManager());
        manager.initialize();
        try {
            manager.listTasks(null, null, null, 10, 0);
        } finally {
            manager.shutdown();
        }

        assertThat(shared.isClosed()).isFalse();
        assertThat(databaseService.getConnection()).isSameAs(shared);
    }
}
