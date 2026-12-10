package com.magrathea.trustengine.infrastructure.x509.persistence.sqlite;

import java.io.IOException;
import java.nio.file.FileAlreadyExistsException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.SQLException;

/** Opens the single-node PKI state database in the deployment's private state directory. */
public final class SqlitePkiDatabase {
    private final String url;

    public SqlitePkiDatabase(Path stateDirectory) throws IOException {
        var path = stateDirectory.toAbsolutePath().normalize();
        if (!Files.isDirectory(path, LinkOption.NOFOLLOW_LINKS)
                || !Files.getPosixFilePermissions(path, LinkOption.NOFOLLOW_LINKS)
                        .equals(PosixFilePermissions.fromString("rwx------"))) {
            throw new IOException("PKI state directory must be owner-only");
        }
        var database = path.resolve("pki-state.sqlite");
        var ownerOnly = PosixFilePermissions.fromString("rw-------");
        try {
            Files.createFile(database, PosixFilePermissions.asFileAttribute(ownerOnly));
        } catch (FileAlreadyExistsException existing) {
            if (!Files.isRegularFile(database, LinkOption.NOFOLLOW_LINKS)
                    || !Files.getPosixFilePermissions(database, LinkOption.NOFOLLOW_LINKS).equals(ownerOnly)
                    || !Files.getOwner(path, LinkOption.NOFOLLOW_LINKS)
                            .equals(Files.getOwner(database, LinkOption.NOFOLLOW_LINKS))) {
                throw new IOException("Unsafe PKI state database", existing);
            }
        }
        url = "jdbc:sqlite:" + database.toUri().toASCIIString();
    }

    public Connection connect() throws SQLException {
        var connection = DriverManager.getConnection(url);
        try (var statement = connection.createStatement()) {
            statement.execute("PRAGMA busy_timeout = 5000");
            statement.execute("PRAGMA synchronous = FULL");
            statement.execute("PRAGMA foreign_keys = ON");
            return connection;
        } catch (SQLException failure) {
            connection.close();
            throw failure;
        }
    }
}
