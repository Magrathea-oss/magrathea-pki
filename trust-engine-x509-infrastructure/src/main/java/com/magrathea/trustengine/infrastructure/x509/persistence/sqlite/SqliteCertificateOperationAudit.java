package com.magrathea.trustengine.infrastructure.x509.persistence.sqlite;

import com.magrathea.trustengine.application.x509.certificate.enrollment.CertificateOperationAudit;
import com.magrathea.trustengine.x509.certificate.identity.CertificateId;
import java.sql.Connection;
import java.sql.SQLException;
import java.util.Optional;

/** Inserts immutable successful operation evidence in the owning PKI transaction. */
final class SqliteCertificateOperationAudit {
    static final String SCHEMA = """
            CREATE TABLE IF NOT EXISTS private_certificate_audit (
                issuer_id TEXT NOT NULL,
                serial TEXT NOT NULL,
                operation TEXT NOT NULL CHECK (operation IN ('ISSUED', 'REVOKED')),
                actor TEXT NOT NULL CHECK (length(actor) BETWEEN 1 AND 256),
                occurred_at TEXT NOT NULL,
                PRIMARY KEY (issuer_id, serial, operation),
                FOREIGN KEY (issuer_id, serial) REFERENCES private_certificate(issuer_id, serial)
            ) STRICT
            """;

    private SqliteCertificateOperationAudit() {}

    static void append(Connection connection, CertificateId id, Operation operation, Optional<CertificateOperationAudit> audit)
            throws SQLException {
        if (audit.isEmpty()) return;
        var evidence = audit.orElseThrow();
        try (var insert = connection.prepareStatement("INSERT INTO private_certificate_audit VALUES (?, ?, ?, ?, ?)")) {
            insert.setString(1, id.issuer().id().toString());
            insert.setString(2, id.serial().toString());
            insert.setString(3, operation.name());
            insert.setString(4, evidence.actor());
            insert.setString(5, evidence.occurredAt().toString());
            if (insert.executeUpdate() != 1) throw new SQLException("Certificate audit evidence was not committed");
        }
    }

    enum Operation { ISSUED, REVOKED }
}
