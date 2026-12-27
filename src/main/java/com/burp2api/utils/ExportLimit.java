package com.burp2api.utils;

import java.util.List;

/**
 * Optional row cap for a full export ({@code max_rows}). A capped export asks
 * the database for one row more than the cap, so it can report whether rows
 * were left out without running a second count query.
 */
public final class ExportLimit {

    private final int maxRows;

    private ExportLimit(int maxRows) {
        this.maxRows = maxRows;
    }

    /**
     * @param raw the {@code max_rows} query parameter, or {@code null} when absent
     * @throws IllegalArgumentException when the value is not a positive integer
     */
    public static ExportLimit parse(String raw) {
        if (raw == null) {
            return new ExportLimit(0);
        }
        int value;
        try {
            value = Integer.parseInt(raw.trim());
        } catch (NumberFormatException e) {
            throw new IllegalArgumentException("max_rows must be a positive integer");
        }
        if (value < 1 || value == Integer.MAX_VALUE) {
            throw new IllegalArgumentException("max_rows must be a positive integer");
        }
        return new ExportLimit(value);
    }

    public boolean isLimited() {
        return maxRows > 0;
    }

    public int maxRows() {
        return maxRows;
    }

    /** The {@code limit} to hand to the search, or {@code null} for no limit. */
    public String queryLimit() {
        return isLimited() ? String.valueOf(maxRows + 1) : null;
    }

    /** Drops rows beyond the cap in place. Returns whether any were dropped. */
    public boolean trim(List<?> rows) {
        if (!isLimited() || rows.size() <= maxRows) {
            return false;
        }
        rows.subList(maxRows, rows.size()).clear();
        return true;
    }
}
