package com.burp2api.services;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.nio.file.Files;
import java.nio.file.Path;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * {@code POST /bchecks/import-file} reads a path the caller names. It must only
 * ever read a BCheck script, not serve as a way to make the extension open an
 * arbitrary file on the operator's machine.
 */
class BCheckImportPathTest {

    @TempDir
    Path tempDir;

    @Test
    void acceptsARegularBcheckFile() throws Exception {
        Path script = Files.writeString(tempDir.resolve("probe.bcheck"), "metadata:\n");

        assertThat(BCheckService.resolveImportPath(script.toString())).isEqualTo(script.toRealPath());
    }

    @Test
    void acceptsAnUppercaseExtension() throws Exception {
        Path script = Files.writeString(tempDir.resolve("PROBE.BCHECK"), "metadata:\n");

        assertThat(BCheckService.resolveImportPath(script.toString())).isEqualTo(script.toRealPath());
    }

    @Test
    void rejectsAFileThatIsNotABcheck() throws Exception {
        Path other = Files.writeString(tempDir.resolve("id_rsa"), "secret");

        assertThatThrownBy(() -> BCheckService.resolveImportPath(other.toString()))
                .isInstanceOf(IllegalArgumentException.class).hasMessageContaining(".bcheck");
    }

    @Test
    void rejectsABcheckNamedSymlinkToAnotherFile() throws Exception {
        Path target = Files.writeString(tempDir.resolve("id_rsa"), "secret");
        Path link = Files.createSymbolicLink(tempDir.resolve("link.bcheck"), target);

        assertThatThrownBy(() -> BCheckService.resolveImportPath(link.toString()))
                .isInstanceOf(IllegalArgumentException.class).hasMessageContaining(".bcheck");
    }

    @Test
    void rejectsMissingFilesAndDirectories() throws Exception {
        Path dir = Files.createDirectory(tempDir.resolve("dir.bcheck"));

        assertThatThrownBy(() -> BCheckService.resolveImportPath(tempDir.resolve("nope.bcheck").toString()))
                .isInstanceOf(IllegalArgumentException.class).hasMessageContaining("not found");
        assertThatThrownBy(() -> BCheckService.resolveImportPath(dir.toString()))
                .isInstanceOf(IllegalArgumentException.class).hasMessageContaining("regular file");
    }

    @Test
    void rejectsAnOversizedFile() throws Exception {
        Path big = Files.write(tempDir.resolve("big.bcheck"), new byte[(int) BCheckService.MAX_IMPORT_FILE_BYTES + 1]);

        assertThatThrownBy(() -> BCheckService.resolveImportPath(big.toString()))
                .isInstanceOf(IllegalArgumentException.class).hasMessageContaining("too large");
    }
}
