package com.magrathea.trustengine.infrastructure.x509.persistence.sqlite;

import com.magrathea.trustengine.application.x509.ca.authority.PrivateAuthorityException;
import com.magrathea.trustengine.application.x509.ca.authority.PrivateAuthorityException.Reason;
import com.magrathea.trustengine.application.x509.ca.authority.PrivateAuthorityRepository;
import com.magrathea.trustengine.application.x509.ca.authority.RegisteredAuthority;
import com.magrathea.trustengine.x509.ca.identity.CaId;
import java.sql.SQLException;
import reactor.core.publisher.Mono;
import reactor.core.scheduler.Scheduler;

/** Stores the staged CA hierarchy and each authority's first certificate in one SQLite row. */
public final class SqlitePrivateAuthorities implements PrivateAuthorityRepository {
    private final SqlitePkiDatabase database;
    private final Scheduler worker;

    public SqlitePrivateAuthorities(SqlitePkiDatabase database, Scheduler worker) {
        this.database = database;
        this.worker = worker;
        try (var connection = database.connect(); var command = connection.createStatement()) {
            command.execute(SqliteAuthorityRow.SCHEMA);
        } catch (SQLException failure) {
            throw unavailable(failure);
        }
    }

    @Override
    public Mono<RegisteredAuthority> find(CaId id) {
        return Mono.fromCallable(() -> {
            try (var connection = database.connect();
                    var query = connection.prepareStatement("SELECT * FROM private_authority WHERE ca_id = ?")) {
                query.setString(1, id.id().toString());
                try (var row = query.executeQuery()) {
                    return row.next() ? SqliteAuthorityRow.read(row) : null;
                }
            } catch (SQLException | IllegalArgumentException failure) {
                throw unavailable(failure);
            }
        }).subscribeOn(worker);
    }

    @Override
    public Mono<RegisteredAuthority> register(RegisteredAuthority authority) {
        return Mono.fromCallable(() -> {
            try (var connection = database.connect(); var command = connection.prepareStatement(SqliteAuthorityRow.INSERT)) {
                SqliteAuthorityRow.bind(command, authority);
                if (command.executeUpdate() != 1) throw new PrivateAuthorityException(Reason.CONFLICT);
                return authority;
            } catch (SQLException failure) {
                throw unavailable(failure);
            }
        }).subscribeOn(worker);
    }

    private static PrivateAuthorityException unavailable(Exception cause) {
        return new PrivateAuthorityException(Reason.STATE_UNAVAILABLE, cause);
    }
}
