# SecureVault – Secure File Encryption System

SecureVault is a Java 21-based file encryption and decryption application that protects files using **AES-256-GCM authenticated encryption**. It supports password-based key derivation, parallel file processing, integrity verification, and a command-line interface.

## Features

- **AES-256-GCM:** Encrypts files with confidentiality and integrity protection.
- **PBKDF2 Key Derivation:** Derives encryption keys from user passwords using PBKDF2WithHmacSHA256.
- **Parallel Processing:** Uses Java ExecutorService and multithreading to process file chunks concurrently.
- **Chunk-Based Encryption:** Processes large files in manageable chunks instead of loading the entire file into memory.
- **Authentication:** Detects incorrect passwords and encrypted-file tampering.
- **File Comparison:** Compares original and decrypted files.
- **CLI Interface:** Provides an interactive terminal-based menu.

## Technology Stack

- Java 21
- Maven
- AES-256-GCM
- PBKDF2WithHmacSHA256
- Java Concurrency API
- JUnit 5

## Architecture

```text
SecureVault
│
├── Main.java
│
├── encryption
│   ├── KeyGenerator.java
│   ├── AESGCMEncryption.java
│   ├── FileEncryptionService.java
│   └── ParallelFileEncryptionService.java
│
├── filehandling
│   └── FileService.java
│
└── test
    └── ParallelFileEncryptionServiceTest.java
```

## How It Works

1. The user selects a file and provides a password.
2. SecureVault generates a random salt.
3. PBKDF2 derives a 256-bit encryption key from the password.
4. The file is divided into chunks.
5. Multiple worker threads encrypt chunks independently using AES-GCM.
6. Encrypted chunks and required metadata are written to the output file.
7. During decryption, each chunk is authenticated before its plaintext is written.

## Requirements

- Java 21 or later
- Maven 3.9 or later

## Build and Run

Clone the repository:

```bash
git clone YOUR_REPOSITORY_URL
cd SecureVault
```

Run tests and build:

```bash
mvn clean package
```

Run the application:

```bash
java -jar target/securevault-1.0-SNAPSHOT.jar
```

## Testing

Run the automated tests:

```bash
mvn clean test
```

Tests cover:

- Small-file encryption and decryption
- Empty-file encryption and decryption
- Large-file round-trip verification
- Incorrect password handling
- Encrypted-data tampering detection
- Invalid thread-count validation

## Security Notes

- Never hardcode production passwords.
- Use strong, unique passwords.
- Keep encryption keys and passwords confidential.
- Preserve the encrypted file's metadata because it is required for decryption.
- AES-GCM authentication detects modifications to encrypted data.

## Project Status

Core encryption, parallel file processing, CLI operations, and automated testing are implemented. Packaging and final validation are in progress.

## Author

Aruman Salik S