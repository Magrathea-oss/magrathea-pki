package com.magrathea.trustengine.infrastructure.x509.persistence.sqlite;

import com.magrathea.trustengine.application.x509.certificate.enrollment.CertificateOperationAudit;
import com.magrathea.trustengine.application.x509.certificate.enrollment.PrivateCertificateException;
import com.magrathea.trustengine.application.x509.certificate.enrollment.PrivateCertificateException.Reason;
import com.magrathea.trustengine.application.x509.certificate.enrollment.PrivateCertificateRepository;
import com.magrathea.trustengine.application.x509.certificate.enrollment.RegisteredCertificate;
import com.magrathea.trustengine.application.x509.certificate.issuance.profile.IssuerSignatureSuite;
import com.magrathea.trustengine.application.x509.certificate.issuance.profile.IssuerSigningProfile;
import com.magrathea.trustengine.application.x509.certificate.issuance.profile.SelectIssuerSigningProfileUseCase.Selection;
import com.magrathea.trustengine.x509.ca.identity.CaId;
import com.magrathea.trustengine.x509.certificate.identity.CertificateId;
import com.magrathea.trustengine.x509.certificate.revocation.RevocationReason;
import com.magrathea.trustengine.x509.certificate.revocation.RevocationRecord;
import com.magrathea.trustengine.x509.deployment.policy.DeploymentPolicyId;
import com.magrathea.trustengine.x509.profile.CertificateProfileId;
import java.math.BigInteger;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import reactor.core.publisher.Mono;
import reactor.core.scheduler.Scheduler;

/** Stores committed leaves and immutable revocation facts in the PKI database. */
public final class SqlitePrivateCertificates implements PrivateCertificateRepository {
    private static final String CERTIFICATE_SCHEMA = """
            CREATE TABLE IF NOT EXISTS private_certificate (
                issuer_id TEXT NOT NULL REFERENCES private_authority(ca_id),
                serial TEXT NOT NULL UNIQUE,
                certificate_profile TEXT NOT NULL,
                proof_profile TEXT NOT NULL,
                signing_profile TEXT NOT NULL,
                signature_suite TEXT NOT NULL,
                policy_id TEXT NOT NULL,
                evaluated_at TEXT NOT NULL,
                certificate BLOB NOT NULL CHECK (length(certificate) > 0),
                PRIMARY KEY (issuer_id, serial)
            ) STRICT
            """;

    private static final String REVOCATION_SCHEMA = """
            CREATE TABLE IF NOT EXISTS private_revocation (
                issuer_id TEXT NOT NULL,
                serial TEXT NOT NULL,
                revoked_at TEXT NOT NULL,
                reason TEXT NOT NULL,
                PRIMARY KEY (issuer_id, serial),
                FOREIGN KEY (issuer_id, serial) REFERENCES private_certificate(issuer_id, serial)
            ) STRICT
            """;

    private final SqlitePkiDatabase database;
    private final Scheduler worker;

    public SqlitePrivateCertificates(SqlitePkiDatabase database, Scheduler worker) {
        this.database = database;
        this.worker = worker;
        try (var connection = database.connect(); var command = connection.createStatement()) {
            command.execute(CERTIFICATE_SCHEMA);
            command.execute(REVOCATION_SCHEMA);
            command.execute(SqliteCertificateOperationAudit.SCHEMA);
        } catch (SQLException failure) {
            throw unavailable(failure);
        }
    }

    @Override
    public Mono<RegisteredCertificate> register(RegisteredCertificate certificate, Optional<CertificateOperationAudit> audit) {
        return Mono.fromCallable(() -> {
            String sql = """
                    INSERT INTO private_certificate (issuer_id, serial, certificate_profile, proof_profile,
                        signing_profile, signature_suite, policy_id, evaluated_at, certificate)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT DO NOTHING
                    """;
            try (var connection = database.connect(); var command = connection.prepareStatement(sql)) {
                connection.setAutoCommit(false);
                var selection = certificate.signingSelection();
                bindId(command, certificate.id());
                command.setString(3, certificate.certificateProfile().value());
                command.setString(4, certificate.csrProofRevision());
                command.setString(5, selection.profile().revision());
                command.setString(6, selection.profile().suite().wireToken());
                command.setString(7, selection.policyId().value());
                command.setString(8, selection.evaluatedAt().toString());
                command.setBytes(9, certificate.certificateDer());
                if (command.executeUpdate() != 1) throw new PrivateCertificateException(Reason.CONFLICT);
                SqliteCertificateOperationAudit.append(connection, certificate.id(),
                        SqliteCertificateOperationAudit.Operation.ISSUED, audit);
                connection.commit();
                return certificate;
            } catch (SQLException failure) {
                throw unavailable(failure);
            }
        }).subscribeOn(worker);
    }

    @Override
    public Mono<RegisteredCertificate> find(CertificateId id) {
        return Mono.fromCallable(() -> {
            String sql = "SELECT * FROM private_certificate WHERE issuer_id = ? AND serial = ?";
            try (var connection = database.connect(); var query = connection.prepareStatement(sql)) {
                bindId(query, id);
                try (var row = query.executeQuery()) {
                    if (!row.next()) return null;
                    var issuerProfile = new IssuerSigningProfile(row.getString("signing_profile"),
                            IssuerSignatureSuite.fromWireToken(row.getString("signature_suite")));
                    var selection = new Selection(issuerProfile, new DeploymentPolicyId(row.getString("policy_id")),
                            Instant.parse(row.getString("evaluated_at")));
                    return new RegisteredCertificate(id, new CertificateProfileId(row.getString("certificate_profile")),
                            row.getString("proof_profile"), selection, row.getBytes("certificate"));
                }
            } catch (SQLException | IllegalArgumentException failure) {
                throw unavailable(failure);
            }
        }).subscribeOn(worker);
    }

    @Override
    public Mono<RevocationRecord> revoke(RevocationRecord revocation, Optional<CertificateOperationAudit> audit) {
        return Mono.fromCallable(() -> {
            String insert = """
                    INSERT INTO private_revocation (issuer_id, serial, revoked_at, reason)
                    SELECT issuer_id, serial, ?, ? FROM private_certificate WHERE issuer_id = ? AND serial = ?
                    ON CONFLICT DO NOTHING
                    """;
            String select = "SELECT * FROM private_revocation WHERE issuer_id = ? AND serial = ?";
            var id = revocation.certificateId();
            try (var connection = database.connect(); var command = connection.prepareStatement(insert);
                    var query = connection.prepareStatement(select)) {
                connection.setAutoCommit(false);
                command.setString(1, revocation.revocationDate().toString());
                command.setString(2, revocation.reason().name());
                command.setString(3, id.issuer().id().toString());
                command.setString(4, id.serial().toString());
                if (command.executeUpdate() == 1) {
                    SqliteCertificateOperationAudit.append(connection, id, SqliteCertificateOperationAudit.Operation.REVOKED, audit);
                    connection.commit();
                    return revocation;
                }

                bindId(query, id);
                try (var row = query.executeQuery()) {
                    if (!row.next()) throw new PrivateCertificateException(Reason.CERTIFICATE_NOT_FOUND);
                    var committed = readRevocation(row, id);
                    if (committed.reason() != revocation.reason()) throw new PrivateCertificateException(Reason.CONFLICT);
                    return committed;
                }
            } catch (SQLException | IllegalArgumentException failure) {
                throw unavailable(failure);
            }
        }).subscribeOn(worker);
    }

    @Override
    public Mono<List<RevocationRecord>> revocations(CaId issuer, int limit) {
        return Mono.fromCallable(() -> {
            String sql = """
                    SELECT * FROM private_revocation WHERE issuer_id = ?
                    ORDER BY CAST(serial AS INTEGER) LIMIT ?
                    """;
            try (var connection = database.connect(); var query = connection.prepareStatement(sql)) {
                query.setString(1, issuer.id().toString());
                query.setLong(2, (long) limit + 1);
                var records = new ArrayList<RevocationRecord>();
                try (var row = query.executeQuery()) {
                    while (row.next()) {
                        if (records.size() == limit) {
                            throw new PrivateCertificateException(Reason.REVOCATION_CAPACITY_EXCEEDED);
                        }
                        var id = CertificateId.of(issuer, new BigInteger(row.getString("serial")));
                        records.add(readRevocation(row, id));
                    }
                }
                return List.copyOf(records);
            } catch (SQLException | IllegalArgumentException failure) {
                throw unavailable(failure);
            }
        }).subscribeOn(worker);
    }

    private static void bindId(PreparedStatement statement, CertificateId id) throws SQLException {
        statement.setString(1, id.issuer().id().toString());
        statement.setString(2, id.serial().toString());
    }

    private static RevocationRecord readRevocation(ResultSet row, CertificateId id) throws SQLException {
        return new RevocationRecord(id, Instant.parse(row.getString("revoked_at")),
                RevocationReason.valueOf(row.getString("reason")));
    }

    private static PrivateCertificateException unavailable(Exception cause) {
        return new PrivateCertificateException(Reason.STATE_UNAVAILABLE, cause);
    }
}
