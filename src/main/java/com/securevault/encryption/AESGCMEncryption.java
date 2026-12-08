
package com.securevault.encryption;

import javax.crypto.Cipher;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;

public class AESGCMEncryption {

    private static final String ALGORITHM = "AES/GCM/NoPadding";

    private static final int NONCE_LENGTH = 12;
    private static final int TAG_LENGTH = 128;

    private final SecureRandom random = new SecureRandom();

    public byte[] encrypt(byte[] data, SecretKey key)
            throws GeneralSecurityException {

        byte[] nonce = new byte[NONCE_LENGTH];

        random.nextBytes(nonce);

        Cipher cipher = Cipher.getInstance(ALGORITHM);

        GCMParameterSpec spec =
                new GCMParameterSpec(TAG_LENGTH, nonce);

        cipher.init(Cipher.ENCRYPT_MODE, key, spec);

        byte[] encryptedData = cipher.doFinal(data);

        // Store nonce before ciphertext.
        byte[] result = new byte[nonce.length + encryptedData.length];

        System.arraycopy(
                nonce, 0, result, 0, nonce.length
        );

        System.arraycopy(
                encryptedData, 0,
                result, nonce.length,
                encryptedData.length
        );

        return result;
    }

    public byte[] decrypt(byte[] encryptedData, SecretKey key)
            throws GeneralSecurityException {

        if (encryptedData == null ||
                encryptedData.length < NONCE_LENGTH + 16) {
            throw new IllegalArgumentException(
                    "Invalid encrypted data"
            );
        }

        byte[] nonce = new byte[NONCE_LENGTH];

        System.arraycopy(
                encryptedData, 0, nonce, 0, NONCE_LENGTH
        );

        byte[] ciphertext = new byte[
                encryptedData.length - NONCE_LENGTH
                ];

        System.arraycopy(
                encryptedData, NONCE_LENGTH,
                ciphertext, 0, ciphertext.length
        );

        Cipher cipher = Cipher.getInstance(ALGORITHM);

        GCMParameterSpec spec =
                new GCMParameterSpec(TAG_LENGTH, nonce);

        cipher.init(Cipher.DECRYPT_MODE, key, spec);

        return cipher.doFinal(ciphertext);
    }
}
