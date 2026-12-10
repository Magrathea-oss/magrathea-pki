package com.magrathea.bootstrap;

import com.magrathea.trustengine.infrastructure.kms.custody.encrypted.EncryptedSoftwareKeyStoreAdapter;
import java.io.UncheckedIOException;
import java.nio.file.Files;
import java.nio.file.Path;

final class RotateSoftwareWrappingKey {
    static final String COMMAND = "rotate-software-wrapping-key";

    private RotateSoftwareWrappingKey() {}

    static void execute(String[] arguments) {
        if (arguments.length != 5) {
            throw new IllegalArgumentException("Expected state directory, previous key, replacement key and protection profile");
        }
        byte[] profile;
        try (var input = Files.newInputStream(Path.of(arguments[4]))) {
            profile = input.readNBytes(4097);
        } catch (java.io.IOException failure) {
            throw new UncheckedIOException("Cannot read software custody protection profile", failure);
        }
        EncryptedSoftwareKeyStoreAdapter.rotateWrappingKey(
                Path.of(arguments[1]), Path.of(arguments[2]), Path.of(arguments[3]), profile);
    }
}
