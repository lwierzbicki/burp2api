package com.burp2api.utils;

import static org.assertj.core.api.Assertions.assertThat;

import java.sql.SQLException;
import org.junit.jupiter.api.Test;

/**
 * Error text returned to an API client must stay useful for debugging without
 * carrying SQL, absolute home-directory paths, or multi-line dumps.
 */
class ErrorMessagesTest {

    @Test
    void keepsAnOrdinaryMessage() {
        assertThat(ErrorMessages.forClient(new IllegalArgumentException("Invalid URL: --help")))
                .isEqualTo("Invalid URL: --help");
    }

    @Test
    void fallsBackToTheExceptionTypeWhenThereIsNoMessage() {
        assertThat(ErrorMessages.forClient(new NullPointerException())).isEqualTo("NullPointerException");
        assertThat(ErrorMessages.forClient(null)).isEqualTo("Unknown error");
    }

    @Test
    void hidesSqlDetailEvenWhenWrapped() {
        SQLException sql = new SQLException("[SQLITE_ERROR] near \"FROM\": syntax error in SELECT secret FROM t");
        String direct = ErrorMessages.forClient(sql);
        String wrapped = ErrorMessages.forClient(new RuntimeException("Query failed: " + sql.getMessage(), sql));

        assertThat(direct).isEqualTo("Database error (details are in the extension log)");
        assertThat(wrapped).isEqualTo(direct);
    }

    @Test
    void replacesTheHomeDirectoryAndKeepsOnlyTheFirstLine() {
        String home = System.getProperty("user.home");
        String message = ErrorMessages.forClient(
                new IllegalStateException(home + "/.burp2api/x.db is locked\n\tat some.Frame(File.java:1)"));

        assertThat(message).isEqualTo("~/.burp2api/x.db is locked");
    }

    @Test
    void capsVeryLongMessages() {
        String message = ErrorMessages.forClient(new IllegalStateException("x".repeat(5000)));

        assertThat(message).hasSize(ErrorMessages.MAX_LENGTH + 3).endsWith("...");
    }
}
