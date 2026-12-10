package com.magrathea.trustengine.infrastructure.kms.custody.encrypted;

import static java.nio.file.LinkOption.NOFOLLOW_LINKS;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;

/** POSIX admission for the encrypted state directory and independently supplied wrapping key. */
final class SoftwareCustodyFiles {
    private SoftwareCustodyFiles() {}

    static void stateDirectory(Path path) throws IOException {
        if (!safePath(path) || !Files.isDirectory(path, NOFOLLOW_LINKS)
                || !Files.getPosixFilePermissions(path, NOFOLLOW_LINKS)
                        .equals(PosixFilePermissions.fromString("rwx------"))
                || !ownedByProcess(path)) {
            throw new IOException("Software custody requires an owner-only state directory");
        }
    }

    static boolean safePath(Path path) {
        for (Path component = path; component != null; component = component.getParent()) {
            if (Files.isSymbolicLink(component)) return false;
        }
        return true;
    }

    static byte[] readWrappingKey(Path state, Path file) throws IOException {
        var path = file.toAbsolutePath().normalize();
        if (path.startsWith(state) || !safePath(path) || !Files.isRegularFile(path, NOFOLLOW_LINKS)
                || !ownedByProcess(path) || !Files.getPosixFilePermissions(path, NOFOLLOW_LINKS)
                        .equals(PosixFilePermissions.fromString("r--------"))
                || Files.size(path) != 32) {
            throw new IOException("Software custody requires a 32-byte owner-read-only wrapping key outside state storage");
        }
        try (var input = Files.newInputStream(path, NOFOLLOW_LINKS)) {
            byte[] key = input.readNBytes(33);
            if (key.length != 32) {
                java.util.Arrays.fill(key, (byte) 0);
                throw new IOException("Wrapping key changed during read");
            }
            return key;
        }
    }

    static boolean ownedByProcess(Path path) throws IOException {
        var service = path.getFileSystem().getUserPrincipalLookupService();
        var user = ProcessHandle.current().info().user().orElseThrow(() -> new IOException("Unknown process owner"));
        return Files.getOwner(path, NOFOLLOW_LINKS).equals(service.lookupPrincipalByName(user));
    }
}
