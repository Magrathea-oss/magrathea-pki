package com.magrathea.trustengine.infrastructure.kms.profile;

import com.magrathea.trustengine.application.kms.profile.KeyBaseProfileEvidencePort;
import com.magrathea.trustengine.application.kms.profile.KeyBaseProfileException;
import com.magrathea.trustengine.application.kms.profile.KeyBaseProfileRevision;
import com.magrathea.trustengine.kms.key.KeyHandle;
import java.nio.file.Path;
import java.sql.Connection;
import java.sql.SQLException;
import java.util.Optional;

/** Single-host immutable creation evidence, keyed by the authoritative KMS handle. */
public final class SqliteKeyBaseProfileEvidenceStore implements KeyBaseProfileEvidencePort {
    private final KeyBaseEvidenceDatabase database;

    public SqliteKeyBaseProfileEvidenceStore(Path stateDirectory) {
        database = new KeyBaseEvidenceDatabase(stateDirectory);
        try (var connection = database.connect(); var command = connection.createStatement()) {
            command.executeUpdate("""
                    CREATE TABLE IF NOT EXISTS key_base_profile_evidence (
                        key_handle TEXT PRIMARY KEY NOT NULL,
                        profile_revision TEXT NOT NULL CHECK(length(profile_revision) = 71)
                    ) STRICT
                    """);
        } catch (SQLException failure) {
            throw KeyBaseEvidenceDatabase.unavailable(failure);
        }
    }

    @Override
    public void bind(KeyHandle handle, KeyBaseProfileRevision revision) {
        try (var connection = database.connect()) {
            connection.setAutoCommit(false);
            try (var insert = connection.prepareStatement("""
                    INSERT INTO key_base_profile_evidence(key_handle, profile_revision) VALUES (?, ?)
                    ON CONFLICT(key_handle) DO NOTHING
                    """)) {
                insert.setString(1, handle.token());
                insert.setString(2, revision.value());
                if (insert.executeUpdate() == 0 && read(connection, handle).filter(revision::equals).isEmpty()) {
                    throw new KeyBaseProfileException(KeyBaseProfileException.Reason.EVIDENCE_CONFLICT);
                }
            }
            connection.commit();
        } catch (SQLException failure) {
            throw KeyBaseEvidenceDatabase.unavailable(failure);
        }
    }

    @Override
    public Optional<KeyBaseProfileRevision> revisionOf(KeyHandle handle) {
        try (var connection = database.connect()) {
            return read(connection, handle);
        } catch (SQLException failure) {
            throw KeyBaseEvidenceDatabase.unavailable(failure);
        }
    }

    private static Optional<KeyBaseProfileRevision> read(Connection connection, KeyHandle handle) throws SQLException {
        try (var select = connection.prepareStatement(
                "SELECT profile_revision FROM key_base_profile_evidence WHERE key_handle = ?")) {
            select.setString(1, handle.token());
            try (var row = select.executeQuery()) {
                return row.next() ? Optional.of(new KeyBaseProfileRevision(row.getString(1))) : Optional.empty();
            }
        }
    }
}
