package com.securevault.filehandling;

import java.io.File;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.util.Arrays;

public class FileService {

    public void validateFile(Path filePath) throws IOException {
        if(!Files.isRegularFile(filePath)) {
            throw new IOException("File does not exist : " + filePath);
        }
    }

    public byte[] readFile(Path filePath) throws IOException {
        validateFile(filePath);

        return Files.readAllBytes(filePath);
    }

    public void writeFile(Path path, byte[] data) throws IOException {
        Path parent = path.getParent();

        if(parent != null) {
            Files.createDirectories(parent);
        }

        Files.write(path, data);
    }

    public void copyFile(Path source, Path destination) throws IOException{
        validateFile(source);
        Files.copy(source, destination, StandardCopyOption.REPLACE_EXISTING);
    }

    public boolean compareFiles(Path first, Path second) throws IOException{
        return Arrays.equals(readFile(first), readFile(second));
    }
}
