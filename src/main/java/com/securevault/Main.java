
package com.securevault;

import com.securevault.encryption.FileEncryptionService;

import java.nio.file.Path;
import java.util.Arrays;
import java.nio.file.Files;

public class Main {

    public static void main(String[] args) {

        FileEncryptionService service =
                new FileEncryptionService();

        Path original = Path.of("input/sample.txt");
        Path encrypted = Path.of("output/sample.enc");
        Path decrypted = Path.of("output/sample-decrypted.txt");

        String password = "WrongPassword@123";

        try {

            System.out.println("===== SECUREVAULT =====");

            service.encryptFile(
                    original,
                    encrypted,
                    password
            );

            System.out.println("Encryption successful!");

            service.decryptFile(
                    encrypted,
                    decrypted,
                    password
            );

            System.out.println("Decryption successful!");

            boolean identical = Arrays.equals(
                    Files.readAllBytes(original),
                    Files.readAllBytes(decrypted)
            );

            System.out.println("Original and decrypted files match: "
                    + identical);

            System.out.println("Encrypted file size: "
                    + Files.size(encrypted) + " bytes");

        } catch (Exception e) {

            System.out.println("Operation failed: " + e.getMessage());
            e.printStackTrace();
        }
    }
}
