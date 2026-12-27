package com.burp2api.handlers;

import io.javalin.http.Context;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Reads a JSON request body for a route. A missing or malformed body is the
 * caller's mistake, so it is answered here with {@code 400} and one error shape
 * instead of falling into a route's catch-all and surfacing as a {@code 500}.
 *
 * <p>Both methods return {@code null} after writing the {@code 400}; the route
 * must return without touching the response again.
 */
final class JsonBody {

    private JsonBody() {
    }

    /** Reads a body that must be a JSON object. */
    @SuppressWarnings("unchecked")
    static Map<String, Object> readObject(Context ctx) {
        return (Map<String, Object>) read(ctx, Map.class);
    }

    /** Reads a body that must deserialize into {@code type}. */
    static <T> T read(Context ctx, Class<T> type) {
        String body = ctx.body();
        if (body == null || body.isBlank()) {
            reject(ctx, "Missing request body", "This endpoint requires a JSON object in the request body");
            return null;
        }
        T value;
        try {
            value = ctx.bodyAsClass(type);
        } catch (Exception e) {
            reject(ctx, "Invalid request body", "The request body is not a valid JSON object for this endpoint");
            return null;
        }
        if (value == null) {
            reject(ctx, "Invalid request body", "The request body must be a JSON object, not null");
        }
        return value;
    }

    private static void reject(Context ctx, String error, String message) {
        Map<String, Object> response = new LinkedHashMap<>();
        response.put("error", error);
        response.put("message", message);
        response.put("path", ctx.path());
        ctx.status(400).json(response);
    }
}
