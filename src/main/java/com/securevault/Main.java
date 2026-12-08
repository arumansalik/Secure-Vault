
package com.securevault;

import com.securevault.encryption.ParallelFileEncryptionService;

import java.io.Console;
import java.io.IOException;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.util.Arrays;
import java.util.Scanner;

public class Main {

    private static final Scanner SCANNER = new Scanner(System.in);

    private static final ParallelFileEncryptionService SERVICE =
            new ParallelFileEncryptionService();

    public static void main(String[] args) {

        System.out.println("====================================");
        System.out.println("          SECUREVAULT");
        System.out.println("      File Encryption Tool");
        System.out.println("====================================");

        boolean running = true;

        while (running) {

            showMenu();

            String choice = SCANNER.nextLine().trim();

            try {
                switch (choice) {

                    case "1" -> encryptFile();

                    case "2" -> decryptFile();

                    case "3" -> compareFiles();

                    case "4" -> {
                        System.out.println("\nThank you for using SecureVault!");
                        running = false;
                    }

                    default -> System.out.println(
                            "\nInvalid choice. Select 1, 2, 3 or 4."
                    );
                }

            } catch (Exception e) {
                System.out.println("\nOperation failed: " + e.getMessage());
            }

            if (running) {
                System.out.println("\nPress Enter to continue...");
                SCANNER.nextLine();
            }
        }

        SCANNER.close();
    }

    private static void showMenu() {

        System.out.println("\n------------------------------------");
        System.out.println("             MAIN MENU");
        System.out.println("------------------------------------");
        System.out.println("1. Encrypt a file");
        System.out.println("2. Decrypt a file");
        System.out.println("3. Compare two files");
        System.out.println("4. Exit");
        System.out.println("------------------------------------");
        System.out.print("Enter your choice: ");
    }

    private static void encryptFile() throws Exception {

        System.out.println("\n===== FILE ENCRYPTION =====");

        Path input = readPath("Enter input file path: ");
        Path output = readPath("Enter output file path (.enc): ");

        if (!Files.isRegularFile(input)) {
            throw new IOException("Input file does not exist.");
        }

        char[] password = readPassword("Enter encryption password: ");
        char[] confirmation = readPassword("Confirm password: ");

        try {

            if (!Arrays.equals(password, confirmation)) {
                throw new IllegalArgumentException(
                        "Passwords do not match."
                );
            }

            if (password.length < 12) {
                throw new IllegalArgumentException(
                        "Password must contain at least 12 characters."
                );
            }

            int threads = readThreadCount();

            String passwordText = new String(password);

            long start = System.currentTimeMillis();

            executeSafely(output, temporaryOutput ->
                    SERVICE.encryptFile(
                            input,
                            temporaryOutput,
                            passwordText,
                            threads
                    )
            );

            long elapsed = System.currentTimeMillis() - start;

            System.out.println("\nEncryption successful!");
            System.out.println("Saved to: " + output.toAbsolutePath());
            System.out.println("Encrypted size: "
                    + Files.size(output) + " bytes");
            System.out.println("Time taken: " + elapsed + " ms");

        } finally {
            Arrays.fill(password, '\0');
            Arrays.fill(confirmation, '\0');
        }
    }

    private static void decryptFile() throws Exception {

        System.out.println("\n===== FILE DECRYPTION =====");

        Path input = readPath("Enter encrypted file path: ");
        Path output = readPath("Enter output file path: ");

        if (!Files.isRegularFile(input)) {
            throw new IOException("Encrypted file does not exist.");
        }

        char[] password = readPassword("Enter decryption password: ");

        try {

            int threads = readThreadCount();

            String passwordText = new String(password);

            long start = System.currentTimeMillis();

            executeSafely(output, temporaryOutput ->
                    SERVICE.decryptFile(
                            input,
                            temporaryOutput,
                            passwordText,
                            threads
                    )
            );

            long elapsed = System.currentTimeMillis() - start;

            System.out.println("\nDecryption successful!");
            System.out.println("Restored file: "
                    + output.toAbsolutePath());
            System.out.println("Restored size: "
                    + Files.size(output) + " bytes");
            System.out.println("Time taken: " + elapsed + " ms");

        } finally {
            Arrays.fill(password, '\0');
        }
    }

    private static void compareFiles() throws IOException {

        System.out.println("\n===== FILE COMPARISON =====");

        Path first = readPath("Enter first file path: ");
        Path second = readPath("Enter second file path: ");

        if (!Files.isRegularFile(first) ||
                !Files.isRegularFile(second)) {
            throw new IOException("One or both files do not exist.");
        }

        boolean identical = Files.mismatch(first, second) == -1;

        if (identical) {
            System.out.println("\nFiles are identical!");
        } else {
            System.out.println("\nFiles are different.");
        }
    }

    private static Path readPath(String message) {

        System.out.print(message);

        String value = SCANNER.nextLine().trim();

        if (value.isEmpty()) {
            throw new IllegalArgumentException(
                    "File path cannot be empty."
            );
        }

        // Supports paths entered inside double quotes.
        if (value.startsWith("\"") && value.endsWith("\"")
                && value.length() >= 2) {
            value = value.substring(1, value.length() - 1);
        }

        return Path.of(value);
    }

    private static char[] readPassword(String message) {

        Console console = System.console();

        if (console != null) {
            char[] password = console.readPassword("%s", message);

            if (password == null) {
                throw new IllegalStateException(
                        "Password input was cancelled."
                );
            }

            return password;
        }

        // IDE fallback: password is visible while typing.
        System.out.print(message);
        return SCANNER.nextLine().toCharArray();
    }

    private static int readThreadCount() {

        int available = Runtime.getRuntime().availableProcessors();

        int defaultThreads = Math.max(1, Math.min(4, available));

        System.out.println(
                "Available processors: " + available
        );

        System.out.print(
                "Enter worker threads (1-64, Enter for "
                        + defaultThreads + "): "
        );

        String value = SCANNER.nextLine().trim();

        if (value.isEmpty()) {
            return defaultThreads;
        }

        int threads;

        try {
            threads = Integer.parseInt(value);
        } catch (NumberFormatException e) {
            throw new IllegalArgumentException(
                    "Enter a valid whole number."
            );
        }

        if (threads < 1 || threads > 64) {
            throw new IllegalArgumentException(
                    "Thread count must be between 1 and 64."
            );
        }

        return threads;
    }

    private static void executeSafely(
            Path output,
            FileOperation operation
    ) throws Exception {

        Path absoluteOutput = output.toAbsolutePath().normalize();
        Path parent = absoluteOutput.getParent();

        if (parent == null) {
            throw new IOException("Invalid output location.");
        }

        Files.createDirectories(parent);

        Path temporaryFile = Files.createTempFile(
                parent,
                ".securevault-",
                ".tmp"
        );

        boolean completed = false;

        try {

            operation.run(temporaryFile);

            try {
                Files.move(
                        temporaryFile,
                        absoluteOutput,
                        StandardCopyOption.ATOMIC_MOVE,
                        StandardCopyOption.REPLACE_EXISTING
                );

            } catch (AtomicMoveNotSupportedException e) {

                Files.move(
                        temporaryFile,
                        absoluteOutput,
                        StandardCopyOption.REPLACE_EXISTING
                );
            }

            completed = true;

        } finally {

            if (!completed) {
                Files.deleteIfExists(temporaryFile);
            }
        }
    }

    @FunctionalInterface
    private interface FileOperation {
        void run(Path temporaryFile) throws Exception;
    }
}
