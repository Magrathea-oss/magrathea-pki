package com.magrathea.trustengine.infrastructure.kms.profile;

import com.magrathea.trustengine.application.kms.profile.KeyBaseProfileException;
import java.io.IOException;
import java.nio.file.FileAlreadyExistsException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.SQLException;

final class KeyBaseEvidenceDatabase {
    private final String url;

    KeyBaseEvidenceDatabase(Path stateDirectory) {
        var directoryMode = PosixFilePermissions.fromString("rwx------");
        var databaseMode = PosixFilePermissions.fromString("rw-------");
        var database = stateDirectory.resolve("key-base-profile-evidence.sqlite").toAbsolutePath().normalize();
        try {
            if (!Files.isDirectory(database.getParent(), LinkOption.NOFOLLOW_LINKS)
                    || !Files.getPosixFilePermissions(database.getParent(), LinkOption.NOFOLLOW_LINKS)
                            .equals(directoryMode)) throw new IOException("Evidence directory must be owner-only");
            try {
                Files.createFile(database, PosixFilePermissions.asFileAttribute(databaseMode));
            } catch (FileAlreadyExistsException existing) {
                if (!Files.isRegularFile(database, LinkOption.NOFOLLOW_LINKS)
                        || !Files.getPosixFilePermissions(database, LinkOption.NOFOLLOW_LINKS).equals(databaseMode)) {
                    throw new IOException("Unsafe evidence database", existing);
                }
            }
        } catch (IOException failure) {
            throw unavailable(failure);
        }
        url = "jdbc:sqlite:" + database.toUri().toASCIIString();
    }

    Connection connect() throws SQLException {
        var connection = DriverManager.getConnection(url);
        try (var statement = connection.createStatement()) {
            statement.execute("PRAGMA busy_timeout = 5000");
            statement.execute("PRAGMA synchronous = FULL");
            return connection;
        } catch (SQLException failure) {
            connection.close();
            throw failure;
        }
    }

    static KeyBaseProfileException unavailable(Exception cause) {
        return new KeyBaseProfileException(KeyBaseProfileException.Reason.EVIDENCE_UNAVAILABLE, cause);
    }
}
