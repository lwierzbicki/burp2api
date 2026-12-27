package com.burp2api.utils;

import java.sql.SQLException;

/**
 * Turns an exception into the text an API client is shown. The full exception
 * belongs in the extension log; the response keeps the first line of the
 * message, which is what a caller needs to correct a request, without SQL
 * statements, the operator's home-directory path, or stack-trace lines.
 */
public final class ErrorMessages {

    static final int MAX_LENGTH = 300;
    private static final String DATABASE_ERROR = "Database error (details are in the extension log)";

    private ErrorMessages() {
    }

    public static String forClient(Throwable error) {
        if (error == null) {
            return "Unknown error";
        }
        int depth = 0;
        for (Throwable cause = error; cause != null && depth < 10; cause = cause.getCause(), depth++) {
            if (cause instanceof SQLException) {
                return DATABASE_ERROR;
            }
        }
        String message = error.getMessage();
        if (message == null || message.isBlank()) {
            return error.getClass().getSimpleName();
        }
        int lineEnd = message.indexOf('\n');
        if (lineEnd >= 0) {
            message = message.substring(0, lineEnd);
        }
        String home = System.getProperty("user.home");
        if (home != null && home.length() > 1) {
            message = message.replace(home, "~");
        }
        message = message.strip();
        if (message.length() > MAX_LENGTH) {
            message = message.substring(0, MAX_LENGTH) + "...";
        }
        return message;
    }
}
