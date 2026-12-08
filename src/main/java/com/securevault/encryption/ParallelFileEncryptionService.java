
package com.securevault.encryption;

import javax.crypto.Cipher;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;
import java.io.BufferedInputStream;
import java.io.BufferedOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;

public class ParallelFileEncryptionService {

    private static final byte[] MAGIC =
            "SVLT0001".getBytes(StandardCharsets.US_ASCII);

    private static final int SALT_LENGTH = 16;
    private static final int PREFIX_LENGTH = 4;
    private static final int NONCE_LENGTH = 12;
    private static final int TAG_LENGTH = 16;
    private static final int HEADER_LENGTH = 44;

    private static final int DEFAULT_CHUNK_SIZE = 1024 * 1024;
    private static final int MAX_CHUNK_SIZE = 16 * 1024 * 1024;

    private static final SecureRandom RANDOM = new SecureRandom();

    private final KeyGenerator keyGenerator = new KeyGenerator();

    public void encryptFile(
            Path input,
            Path output,
            String password,
            int threadCount
    ) throws IOException, GeneralSecurityException, InterruptedException {

        validatePaths(input, output);
        validateThreadCount(threadCount);

        long fileSize = Files.size(input);

        int chunkSize = DEFAULT_CHUNK_SIZE;

        long chunksLong = Math.max(
                1,
                fileSize / chunkSize
                        + (fileSize % chunkSize == 0 ? 0 : 1)
        );

        if (chunksLong > Integer.MAX_VALUE) {
            throw new IOException("File contains too many chunks");
        }

        int chunkCount = (int) chunksLong;

        byte[] salt = new byte[SALT_LENGTH];
        byte[] noncePrefix = new byte[PREFIX_LENGTH];

        RANDOM.nextBytes(salt);
        RANDOM.nextBytes(noncePrefix);

        SecretKey key = keyGenerator.deriveKey(password, salt);

        // Header: magic + salt + nonce prefix + chunk size
        //         + original file size + chunk count
        byte[] header = createHeader(
                salt,
                noncePrefix,
                chunkSize,
                fileSize,
                chunkCount
        );

        int batchSize = threadCount * 2;

        ExecutorService executor =
                Executors.newFixedThreadPool(threadCount);

        try (
                InputStream in = new BufferedInputStream(
                        Files.newInputStream(input)
                );
                OutputStream out = new BufferedOutputStream(
                        Files.newOutputStream(output))
        ) {

            out.write(header);

            long remaining = fileSize;
            long chunkIndex = 0;

            while (chunkIndex < chunkCount) {

                List<Future<byte[]>> batch = new ArrayList<>();

                int currentBatchSize = Math.min(
                        batchSize,
                        chunkCount - (int) chunkIndex
                );

                for (int i = 0; i < currentBatchSize; i++) {

                    int plainLength = (int) Math.min(
                            chunkSize,
                            remaining
                    );

                    byte[] plainChunk = in.readNBytes(plainLength);

                    if (plainChunk.length != plainLength) {
                        throw new IOException(
                                "Input file changed or ended unexpectedly"
                        );
                    }

                    final long index = chunkIndex;
                    final int length = plainLength;

                    batch.add(executor.submit(() ->
                            encryptChunk(
                                    plainChunk,
                                    key,
                                    noncePrefix,
                                    header,
                                    index,
                                    length
                            )
                    ));

                    remaining -= plainLength;
                    chunkIndex++;
                }

                // Futures are collected in submission order.
                // Output therefore stays in the original file order.
                writeResults(batch, out);
            }

            if (in.read() != -1) {
                throw new IOException(
                        "Input file changed while encryption was running"
                );
            }

        } finally {
            executor.shutdownNow();

            if (!executor.awaitTermination(30,
                    java.util.concurrent.TimeUnit.SECONDS)) {
                throw new IOException(
                        "Worker threads did not terminate in time."
                );
            }
        }
    }

    public void decryptFile(
            Path input,
            Path output,
            String password,
            int threadCount
    ) throws IOException, GeneralSecurityException, InterruptedException {

        validatePaths(input, output);
        validateThreadCount(threadCount);

        int batchSize = threadCount * 2;

        ExecutorService executor =
                Executors.newFixedThreadPool(threadCount);

        try (
                InputStream in = new BufferedInputStream(
                        Files.newInputStream(input)
                );
                OutputStream out = new BufferedOutputStream(
                        Files.newOutputStream(output))
        ) {

            byte[] header = in.readNBytes(HEADER_LENGTH);

            if (header.length != HEADER_LENGTH) {
                throw new IOException("Invalid or incomplete encrypted file");
            }

            ByteBuffer buffer = ByteBuffer.wrap(header);

            byte[] magic = new byte[MAGIC.length];
            buffer.get(magic);

            if (!Arrays.equals(magic, MAGIC)) {
                throw new IOException(
                        "Invalid SecureVault file format"
                );
            }

            byte[] salt = new byte[SALT_LENGTH];
            buffer.get(salt);

            byte[] noncePrefix = new byte[PREFIX_LENGTH];
            buffer.get(noncePrefix);

            int chunkSize = buffer.getInt();
            long originalSize = buffer.getLong();
            int chunkCount = buffer.getInt();

            validateHeader(chunkSize, originalSize, chunkCount);

            SecretKey key = keyGenerator.deriveKey(password, salt);

            long remaining = originalSize;
            long chunkIndex = 0;

            while (chunkIndex < chunkCount) {

                List<Future<byte[]>> batch = new ArrayList<>();

                int currentBatchSize = Math.min(
                        batchSize,
                        chunkCount - (int) chunkIndex
                );

                for (int i = 0; i < currentBatchSize; i++) {

                    int plainLength = (int) Math.min(
                            chunkSize,
                            remaining
                    );

                    int encryptedLength = plainLength + TAG_LENGTH;

                    byte[] encryptedChunk =
                            in.readNBytes(encryptedLength);

                    if (encryptedChunk.length != encryptedLength) {
                        throw new IOException(
                                "Encrypted file is incomplete"
                        );
                    }

                    final long index = chunkIndex;
                    final int length = plainLength;

                    batch.add(executor.submit(() ->
                            decryptChunk(
                                    encryptedChunk,
                                    key,
                                    noncePrefix,
                                    header,
                                    index,
                                    length
                            )
                    ));

                    remaining -= plainLength;
                    chunkIndex++;
                }

                writeResults(batch, out);
            }

            if (in.read() != -1) {
                throw new IOException(
                        "Unexpected extra data in encrypted file"
                );
            }

        } finally {
            executor.shutdownNow();

            if (!executor.awaitTermination(30,
                    java.util.concurrent.TimeUnit.SECONDS)) {
                throw new IOException(
                        "Worker threads did not terminate in time."
                );
            }
        }
    }

    private byte[] createHeader(
            byte[] salt,
            byte[] noncePrefix,
            int chunkSize,
            long fileSize,
            int chunkCount
    ) {

        ByteBuffer buffer = ByteBuffer.allocate(HEADER_LENGTH);

        buffer.put(MAGIC);
        buffer.put(salt);
        buffer.put(noncePrefix);
        buffer.putInt(chunkSize);
        buffer.putLong(fileSize);
        buffer.putInt(chunkCount);

        return buffer.array();
    }

    private byte[] encryptChunk(
            byte[] data,
            SecretKey key,
            byte[] noncePrefix,
            byte[] header,
            long index,
            int plainLength
    ) throws GeneralSecurityException {

        return performCipher(
                Cipher.ENCRYPT_MODE,
                data,
                key,
                noncePrefix,
                header,
                index,
                plainLength
        );
    }

    private byte[] decryptChunk(
            byte[] data,
            SecretKey key,
            byte[] noncePrefix,
            byte[] header,
            long index,
            int plainLength
    ) throws GeneralSecurityException {

        return performCipher(
                Cipher.DECRYPT_MODE,
                data,
                key,
                noncePrefix,
                header,
                index,
                plainLength
        );
    }

    private byte[] performCipher(
            int mode,
            byte[] data,
            SecretKey key,
            byte[] noncePrefix,
            byte[] header,
            long index,
            int plainLength
    ) throws GeneralSecurityException {

        // Every chunk gets a unique 12-byte nonce:
        // 4-byte random file prefix + 8-byte chunk index.
        byte[] nonce = ByteBuffer.allocate(NONCE_LENGTH)
                .put(noncePrefix)
                .putLong(index)
                .array();

        // Authenticate the header and this chunk's position/length.
        byte[] aad = ByteBuffer.allocate(
                        header.length + Long.BYTES + Integer.BYTES
                )
                .put(header)
                .putLong(index)
                .putInt(plainLength)
                .array();

        // Cipher instances must not be shared between threads.
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");

        GCMParameterSpec spec =
                new GCMParameterSpec(128, nonce);

        cipher.init(mode, key, spec);
        cipher.updateAAD(aad);

        return cipher.doFinal(data);
    }

    private void writeResults(
            List<Future<byte[]>> batch,
            OutputStream out
    ) throws IOException, GeneralSecurityException, InterruptedException {

        for (Future<byte[]> future : batch) {

            try {
                byte[] result = future.get();
                out.write(result);

            } catch (ExecutionException e) {

                for (Future<byte[]> task : batch) {
                    task.cancel(true);
                }

                Throwable cause = e.getCause();

                if (cause instanceof GeneralSecurityException securityError) {
                    throw securityError;
                }

                throw new IOException(
                        "Parallel processing failed",
                        cause
                );
            }
        }
    }

    private void validateHeader(
            int chunkSize,
            long originalSize,
            int chunkCount
    ) throws IOException {

        if (chunkSize <= 0 || chunkSize > MAX_CHUNK_SIZE) {
            throw new IOException("Invalid chunk size");
        }

        if (originalSize < 0 || chunkCount < 1) {
            throw new IOException("Invalid file metadata");
        }

        long expectedCount = Math.max(
                1,
                originalSize / chunkSize
                        + (originalSize % chunkSize == 0 ? 0 : 1)
        );

        if (expectedCount != chunkCount) {
            throw new IOException("Invalid chunk count");
        }
    }

    private void validateThreadCount(int threadCount) {

        if (threadCount < 1 || threadCount > 64) {
            throw new IllegalArgumentException(
                    "Thread count must be between 1 and 64"
            );
        }
    }

    private void validatePaths(
            Path input,
            Path output
    ) throws IOException {

        if (!Files.isRegularFile(input)) {
            throw new IOException("Input file does not exist: " + input);
        }

        Path source = input.toAbsolutePath().normalize();
        Path destination = output.toAbsolutePath().normalize();

        if (source.equals(destination)) {
            throw new IOException(
                    "Input and output paths must be different."
            );
        }

        if (Files.isDirectory(destination)) {
            throw new IOException(
                    "Output path must be a file, not a directory."
            );
        }

        Path parent = destination.getParent();

        if (parent != null) {
            Files.createDirectories(parent);
        }
    }
}
