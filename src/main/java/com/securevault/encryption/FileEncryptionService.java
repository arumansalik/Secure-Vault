
package com.securevault.encryption;

import javax.crypto.SecretKey;
import java.nio.file.Files;
import java.nio.file.Path;
import java.io.IOException;
import java.security.GeneralSecurityException;

public class FileEncryptionService {

    private final KeyGenerator keyGenerator = new KeyGenerator();
    private final AESGCMEncryption aes = new AESGCMEncryption();

    private static final int SALT_LENGTH = 16;
    private static final int NONCE_LENGTH = 12;
    private static final int TAG_LENGTH = 16;

    public void encryptFile(
            Path input,
            Path output,
            String password
    ) throws IOException, GeneralSecurityException {

        byte[] originalData = Files.readAllBytes(input);

        byte[] salt = keyGenerator.generateSalt();

        SecretKey key = keyGenerator.deriveKey(password, salt);

        byte[] encryptedData = aes.encrypt(originalData, key);

        // Combine salt + nonce + ciphertext + tag
        byte[] result = new byte[salt.length + encryptedData.length];

        System.arraycopy(
                salt, 0, result, 0, salt.length
        );

        System.arraycopy(
                encryptedData, 0,
                result, salt.length,
                encryptedData.length
        );

        Files.createDirectories(output.toAbsolutePath().getParent());
        Files.write(output, result);
    }

    public void decryptFile(
            Path input,
            Path output,
            String password
    ) throws IOException, GeneralSecurityException {

        byte[] encryptedData = Files.readAllBytes(input);

        if (encryptedData.length < SALT_LENGTH + NONCE_LENGTH + TAG_LENGTH) {
            throw new IllegalArgumentException("Invalid encrypted file");
        }

        byte[] salt = new byte[SALT_LENGTH];

        System.arraycopy(
                encryptedData, 0,
                salt, 0,
                SALT_LENGTH
        );

        byte[] payload = new byte[encryptedData.length - SALT_LENGTH];

        System.arraycopy(
                encryptedData, SALT_LENGTH,
                payload, 0,
                payload.length
        );

        SecretKey key = keyGenerator.deriveKey(password, salt);

        byte[] decryptedData = aes.decrypt(payload, key);

        Files.createDirectories(output.toAbsolutePath().getParent());
        Files.write(output, decryptedData);
    }
}
