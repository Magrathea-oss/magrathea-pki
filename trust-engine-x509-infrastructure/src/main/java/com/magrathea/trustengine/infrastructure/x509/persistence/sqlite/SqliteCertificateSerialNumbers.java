package com.magrathea.trustengine.infrastructure.x509.persistence.sqlite;

import com.magrathea.trustengine.application.x509.certificate.issuance.CertificateSerialAllocationException;
import com.magrathea.trustengine.application.x509.certificate.issuance.CertificateSerialNumberPort;
import java.math.BigInteger;
import java.sql.SQLException;
import java.util.Objects;
import reactor.core.publisher.Mono;
import reactor.core.scheduler.Scheduler;

/** Stores the last reserved deployment-wide serial, including numbers consumed by failed issuance. */
public final class SqliteCertificateSerialNumbers implements CertificateSerialNumberPort {
    private final SqlitePkiDatabase database;
    private final Scheduler worker;

    public SqliteCertificateSerialNumbers(SqlitePkiDatabase database, Scheduler worker) {
        this.database = Objects.requireNonNull(database, "database");
        this.worker = Objects.requireNonNull(worker, "worker");
        try (var connection = database.connect(); var command = connection.createStatement()) {
            command.execute("""
                    CREATE TABLE IF NOT EXISTS certificate_serial_sequence (
                        singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
                        last_reserved INTEGER NOT NULL CHECK (last_reserved > 0)
                    ) STRICT
                    """);
        } catch (SQLException failure) {
            throw new CertificateSerialAllocationException(failure);
        }
    }

    @Override
    public Mono<BigInteger> reserve() {
        return Mono.fromCallable(this::reserveCommitted).subscribeOn(worker);
    }

    private BigInteger reserveCommitted() {
        try (var connection = database.connect()) {
            connection.setAutoCommit(false);
            long serial;
            try (var command = connection.createStatement(); var row = command.executeQuery("""
                    INSERT INTO certificate_serial_sequence (singleton, last_reserved) VALUES (1, 1)
                    ON CONFLICT(singleton) DO UPDATE SET last_reserved = last_reserved + 1
                    WHERE last_reserved < 9223372036854775807
                    RETURNING last_reserved
                    """)) {
                if (!row.next()) throw new CertificateSerialAllocationException();
                serial = row.getLong(1);
            }
            connection.commit();
            return BigInteger.valueOf(serial);
        } catch (SQLException failure) {
            throw new CertificateSerialAllocationException(failure);
        }
    }
}
