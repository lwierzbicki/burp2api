package com.burp2api.utils;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.Test;

/**
 * {@code /proxy/search/download} exports every matching row unless the caller
 * sets {@code max_rows}; a capped export must say that it was cut short.
 */
class ExportLimitTest {

    @Test
    void absentMeansUnlimited() {
        ExportLimit limit = ExportLimit.parse(null);

        assertThat(limit.isLimited()).isFalse();
        assertThat(limit.queryLimit()).isNull();
        List<Integer> rows = new ArrayList<>(List.of(1, 2, 3));
        assertThat(limit.trim(rows)).isFalse();
        assertThat(rows).hasSize(3);
    }

    @Test
    void fetchesOneExtraRowToDetectTruncation() {
        ExportLimit limit = ExportLimit.parse("2");

        assertThat(limit.isLimited()).isTrue();
        assertThat(limit.maxRows()).isEqualTo(2);
        assertThat(limit.queryLimit()).isEqualTo("3");

        List<Integer> rows = new ArrayList<>(List.of(1, 2, 3));
        assertThat(limit.trim(rows)).isTrue();
        assertThat(rows).containsExactly(1, 2);

        List<Integer> exact = new ArrayList<>(List.of(1, 2));
        assertThat(limit.trim(exact)).isFalse();
        assertThat(exact).containsExactly(1, 2);
    }

    @Test
    void rejectsValuesThatAreNotPositiveIntegers() {
        for (String bad : List.of("0", "-1", "abc", "1.5", "", "99999999999")) {
            assertThatThrownBy(() -> ExportLimit.parse(bad))
                    .as("max_rows=%s", bad)
                    .isInstanceOf(IllegalArgumentException.class)
                    .hasMessageContaining("max_rows");
        }
    }
}
