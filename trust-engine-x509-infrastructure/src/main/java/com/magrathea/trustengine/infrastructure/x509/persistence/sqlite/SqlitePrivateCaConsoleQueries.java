package com.magrathea.trustengine.infrastructure.x509.persistence.sqlite;

import com.magrathea.trustengine.application.x509.console.PrivateCaConsoleQueries;
import com.magrathea.trustengine.x509.ca.identity.CaId;
import com.magrathea.trustengine.x509.certificate.identity.CertificateId;
import com.magrathea.trustengine.x509.certificate.revocation.RevocationReason;
import com.magrathea.trustengine.x509.profile.CertificateProfileId;
import java.io.IOException;
import java.math.BigInteger;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Optional;
import java.util.OptionalLong;
import org.bouncycastle.cert.X509CertificateHolder;
import reactor.core.publisher.Mono;
import reactor.core.scheduler.Scheduler;

/** Projects the existing certificate and audit tables using bounded keyset reads. */
public final class SqlitePrivateCaConsoleQueries implements PrivateCaConsoleQueries {
    private final SqlitePkiDatabase database;
    private final Scheduler worker;

    public SqlitePrivateCaConsoleQueries(SqlitePkiDatabase database, Scheduler worker) {
        this.database = database;
        this.worker = worker;
    }

    @Override
    public Mono<Page<Certificate>> certificates(long through) {
        return page(through, """
                SELECT c.rowid AS position, c.issuer_id, c.serial, c.certificate_profile, c.certificate,
                       r.revoked_at, r.reason
                FROM private_certificate c
                LEFT JOIN private_revocation r ON r.issuer_id = c.issuer_id AND r.serial = c.serial
                WHERE c.rowid <= ?
                ORDER BY c.rowid DESC LIMIT ?
                """, SqlitePrivateCaConsoleQueries::certificate);
    }

    @Override
    public Mono<Page<AuditEntry>> audit(long through) {
        return page(through, """
                SELECT rowid AS position, issuer_id, serial, operation, actor, occurred_at
                FROM private_certificate_audit WHERE rowid <= ?
                ORDER BY rowid DESC LIMIT ?
                """, row -> new AuditEntry(identity(row), Operation.valueOf(row.getString("operation")),
                        row.getString("actor"), Instant.parse(row.getString("occurred_at"))));
    }

    private <T> Mono<Page<T>> page(long through, String sql, RowProjection<T> projection) {
        return Mono.fromCallable(() -> {
            try (var connection = database.connect(); var command = connection.prepareStatement(sql)) {
                command.setLong(1, through);
                command.setInt(2, PAGE_SIZE + 1);
                var entries = new ArrayList<T>(PAGE_SIZE);
                try (var rows = command.executeQuery()) {
                    while (rows.next()) {
                        if (entries.size() == PAGE_SIZE) {
                            return new Page<>(entries, OptionalLong.of(rows.getLong("position")));
                        }
                        entries.add(projection.read(rows));
                    }
                }
                return new Page<>(entries, OptionalLong.empty());
            }
        }).subscribeOn(worker);
    }

    private static Certificate certificate(ResultSet row) throws SQLException, IOException {
        var certificate = new X509CertificateHolder(row.getBytes("certificate"));
        String revokedAt = row.getString("revoked_at");
        var revocation = revokedAt == null ? Optional.<Revocation>empty() : Optional.of(new Revocation(
                RevocationReason.valueOf(row.getString("reason")), Instant.parse(revokedAt)));
        return new Certificate(identity(row), new CertificateProfileId(row.getString("certificate_profile")),
                certificate.getSubject().toString(), certificate.getNotBefore().toInstant(),
                certificate.getNotAfter().toInstant(), revocation);
    }

    private static CertificateId identity(ResultSet row) throws SQLException {
        return CertificateId.of(CaId.fromString(row.getString("issuer_id")), new BigInteger(row.getString("serial")));
    }

    @FunctionalInterface
    private interface RowProjection<T> {
        T read(ResultSet row) throws SQLException, IOException;
    }
}
