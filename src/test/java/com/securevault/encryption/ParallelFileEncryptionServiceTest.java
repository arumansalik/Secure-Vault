
package com.securevault.encryption;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.util.Arrays;

import static org.junit.jupiter.api.Assertions.*;

class ParallelFileEncryptionServiceTest {

    @TempDir
    Path tempDir;

    private ParallelFileEncryptionService service;

    private static final String PASSWORD =
            "SecureVault@Test2026";

    @BeforeEach
    void setUp() {
        service = new ParallelFileEncryptionService();
    }

    @Test
    void shouldEncryptAndDecryptSmallFile() throws Exception {

        Path original = tempDir.resolve("original.txt");
        Path encrypted = tempDir.resolve("original.enc");
        Path decrypted = tempDir.resolve("decrypted.txt");

        byte[] content =
                "SecureVault protects confidential files."
                        .getBytes();

        Files.write(original, content);

        service.encryptFile(original, encrypted, PASSWORD, 2);
        service.decryptFile(encrypted, decrypted, PASSWORD, 2);

        assertTrue(Files.exists(encrypted));
        assertArrayEquals(
                Files.readAllBytes(original),
                Files.readAllBytes(decrypted)
        );
    }

    @Test
    void shouldHandleEmptyFile() throws Exception {

        Path original = tempDir.resolve("empty.txt");
        Path encrypted = tempDir.resolve("empty.enc");
        Path decrypted = tempDir.resolve("empty-restored.txt");

        Files.write(original, new byte[0]);

        service.encryptFile(original, encrypted, PASSWORD, 2);
        service.decryptFile(encrypted, decrypted, PASSWORD, 2);

        assertEquals(0, Files.size(decrypted));
        assertEquals(-1, Files.mismatch(original, decrypted));
    }

    @Test
    void shouldHandleLargeFile() throws Exception {

        Path original = tempDir.resolve("large.bin");
        Path encrypted = tempDir.resolve("large.enc");
        Path decrypted = tempDir.resolve("large-restored.bin");

        byte[] content = new byte[5 * 1024 * 1024];
        new SecureRandom().nextBytes(content);

        Files.write(original, content);

        service.encryptFile(original, encrypted, PASSWORD, 4);
        service.decryptFile(encrypted, decrypted, PASSWORD, 4);

        assertEquals(-1, Files.mismatch(original, decrypted));
    }

    @Test
    void shouldRejectWrongPassword() throws Exception {

        Path original = tempDir.resolve("secret.txt");
        Path encrypted = tempDir.resolve("secret.enc");
        Path decrypted = tempDir.resolve("wrong-password.txt");

        Files.writeString(original, "Confidential information");

        service.encryptFile(original, encrypted, PASSWORD, 2);

        assertThrows(
                GeneralSecurityException.class,
                () -> service.decryptFile(
                        encrypted,
                        decrypted,
                        "WrongPassword@123",
                        2
                )
        );
    }

    @Test
    void shouldRejectTamperedEncryptedFile() throws Exception {

        Path original = tempDir.resolve("data.txt");
        Path encrypted = tempDir.resolve("data.enc");
        Path tampered = tempDir.resolve("tampered.enc");
        Path decrypted = tempDir.resolve("tampered-output.txt");

        Files.writeString(original, "Important confidential content");

        service.encryptFile(original, encrypted, PASSWORD, 2);

        byte[] data = Files.readAllBytes(encrypted);

        // Header is 44 bytes. Change a ciphertext byte.
        data[44] ^= 1;

        Files.write(tampered, data);

        assertThrows(
                GeneralSecurityException.class,
                () -> service.decryptFile(
                        tampered,
                        decrypted,
                        PASSWORD,
                        2
                )
        );
    }

    @Test
    void shouldRejectInvalidThreadCount() {

        Path input = tempDir.resolve("input.txt");
        Path output = tempDir.resolve("output.enc");

        assertDoesNotThrow(() ->
                Files.writeString(input, "test")
        );

        assertThrows(
                IllegalArgumentException.class,
                () -> service.encryptFile(
                        input,
                        output,
                        PASSWORD,
                        0
                )
        );
    }
}
