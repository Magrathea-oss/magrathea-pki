package com.magrathea.trustengine.infrastructure.kms.custody.encrypted;

import static java.nio.file.LinkOption.NOFOLLOW_LINKS;

import com.magrathea.trustengine.infrastructure.kms.custody.encrypted.CustodyRecordCipher.Envelope;
import java.io.IOException;
import java.nio.file.FileAlreadyExistsException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;

/** Durable current-state repository for authenticated encrypted custody records. */
final class SqliteEncryptedCustody {
    static final String FILE_NAME = "kms-encrypted-custody.sqlite";
    private static final String TABLE = """
            CREATE TABLE encrypted_custody (
                identity TEXT PRIMARY KEY NOT NULL,
                salt BLOB NOT NULL CHECK (length(salt) = 32),
                nonce BLOB NOT NULL CHECK (length(nonce) = 12),
                document BLOB NOT NULL CHECK (length(document) BETWEEN 17 AND 8192)
            ) STRICT
            """;

    private final String url;
    private final boolean fresh;

    SqliteEncryptedCustody(Path stateDirectory) throws IOException {
        SoftwareCustodyFiles.stateDirectory(stateDirectory);
        var path = stateDirectory.resolve(FILE_NAME);
        var permissions = PosixFilePermissions.fromString("rw-------");
        boolean created = false;
        try {
            Files.createFile(path, PosixFilePermissions.asFileAttribute(permissions));
            created = true;
        } catch (FileAlreadyExistsException existing) {
            if (!Files.isRegularFile(path, NOFOLLOW_LINKS) || !SoftwareCustodyFiles.ownedByProcess(path)
                    || !Files.getPosixFilePermissions(path, NOFOLLOW_LINKS).equals(permissions)) {
                throw new IOException("Unsafe encrypted custody database", existing);
            }
        }
        url = "jdbc:sqlite:" + path.toUri().toASCIIString();
        fresh = created;
    }

    void validateStore(String marker, CustodyRecordCipher cipher, byte[] verification)
            throws java.security.GeneralSecurityException, SQLException {
        if (fresh) {
            try (var connection = connect(); var schema = connection.createStatement()) {
                connection.setAutoCommit(false);
                // Prepare the insert only after the table exists.
                schema.execute(TABLE);
                try (var header = connection.prepareStatement("INSERT INTO encrypted_custody VALUES (?, ?, ?, ?)")) {
                    bindInsert(header, marker, cipher.seal(marker, verification));
                    header.executeUpdate();
                }
                connection.commit();
            }
            return;
        }
        var plaintext = cipher.open(marker, find(marker).orElseThrow(() -> new SQLException("Custody header missing")));
        if (!java.security.MessageDigest.isEqual(plaintext, verification)) {
            throw new java.security.GeneralSecurityException("Unexpected custody header");
        }
    }

    Optional<Envelope> find(String identity) throws SQLException {
        try (var connection = connect();
                var query = connection.prepareStatement("SELECT salt, nonce, document FROM encrypted_custody WHERE identity = ?")) {
            query.setString(1, identity);
            try (var row = query.executeQuery()) {
                return row.next() ? Optional.of(read(row)) : Optional.empty();
            }
        }
    }

    void insert(String identity, Envelope envelope) throws SQLException {
        try (var connection = connect();
                var command = connection.prepareStatement("INSERT INTO encrypted_custody VALUES (?, ?, ?, ?)")) {
            bindInsert(command, identity, envelope);
            if (command.executeUpdate() != 1) throw new SQLException("Custody write was not committed");
        }
    }

    void replace(String identity, Envelope previous, Envelope next) throws SQLException {
        try (var connection = connect(); var command = connection.prepareStatement("""
                UPDATE encrypted_custody SET salt = ?, nonce = ?, document = ?
                WHERE identity = ? AND salt = ? AND nonce = ? AND document = ?
                """)) {
            bindEnvelope(command, next, 1);
            command.setString(4, identity);
            bindEnvelope(command, previous, 5);
            if (command.executeUpdate() != 1) throw new SQLException("Custody record changed concurrently");
        }
    }

    /** Rewraps every authenticated record and the store header in one durable transaction. */
    void rewrap(CustodyRecordCipher oldCipher, CustodyRecordCipher newCipher)
            throws java.security.GeneralSecurityException, SQLException {
        try (var connection = connect();
                var next = connection.prepareStatement("""
                        SELECT identity, salt, nonce, document FROM encrypted_custody
                        WHERE identity > ? ORDER BY identity LIMIT 1
                        """);
                var write = connection.prepareStatement("""
                        UPDATE encrypted_custody SET salt = ?, nonce = ?, document = ? WHERE identity = ?
                        """)) {
            connection.setAutoCommit(false);
            String prior = "";
            while (true) {
                next.setString(1, prior);
                Envelope old;
                try (var row = next.executeQuery()) {
                    if (!row.next()) break;
                    prior = row.getString("identity");
                    old = read(row);
                }
                byte[] plaintext = oldCipher.open(prior, old);
                try {
                    bindEnvelope(write, newCipher.seal(prior, plaintext), 1);
                    write.setString(4, prior);
                    if (write.executeUpdate() != 1) throw new SQLException("Custody rotation write lost");
                } finally {
                    java.util.Arrays.fill(plaintext, (byte) 0);
                }
            }
            connection.commit();
        }
    }

    List<String> keyHandles() throws SQLException {
        try (var connection = connect(); var query = connection.createStatement();
                var row = query.executeQuery("SELECT identity FROM encrypted_custody WHERE identity LIKE 'key:%'")) {
            var ids = new ArrayList<String>();
            while (row.next()) ids.add(row.getString(1).substring(4));
            return List.copyOf(ids);
        }
    }

    private Connection connect() throws SQLException {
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

    private static void bindInsert(PreparedStatement insert, String identity, Envelope envelope) throws SQLException {
        insert.setString(1, identity);
        bindEnvelope(insert, envelope, 2);
    }

    private static void bindEnvelope(PreparedStatement command, Envelope envelope, int first) throws SQLException {
        command.setBytes(first, envelope.salt());
        command.setBytes(first + 1, envelope.nonce());
        command.setBytes(first + 2, envelope.ciphertext());
    }

    private static Envelope read(ResultSet row) throws SQLException {
        return new Envelope(row.getBytes("salt"), row.getBytes("nonce"), row.getBytes("document"));
    }
}
