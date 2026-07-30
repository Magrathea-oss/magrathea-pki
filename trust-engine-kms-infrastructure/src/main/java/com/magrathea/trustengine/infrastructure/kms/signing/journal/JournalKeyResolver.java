package com.magrathea.trustengine.infrastructure.kms.signing.journal;
import com.magrathea.trustengine.application.kms.signing.SigningResultJournalKeyProvider;
import com.magrathea.trustengine.application.kms.signing.SigningResultJournalKeys;
import com.magrathea.trustengine.application.kms.signing.SigningResultReplayUnavailableException;
import com.magrathea.trustengine.infrastructure.kms.signing.durability.SigningResultJournalFailure;
import java.util.Objects;
/**
 * Resolves current and historical signing-result journal keys from the key provider.
 */
public final class JournalKeyResolver {
    private final SigningResultJournalKeyProvider keyProvider;
    public JournalKeyResolver(SigningResultJournalKeyProvider keyProvider) {
        this.keyProvider = Objects.requireNonNull(keyProvider, "keyProvider");
    }
    public SigningResultJournalKeys requireCurrentKeys() {
        SigningResultJournalKeys keys = keyProvider.currentKeys();
        if (keys == null) {
            throw new SigningResultJournalFailure(
                    "External signing-result journal keys are unavailable");
        }
        return keys;
    }
    public SigningResultJournalKeys requireKeys(String keyIdentifier) {
        try {
            SigningResultJournalKeys keys =
                    keyProvider.historicalKeysFor(keyIdentifier);
            if (keys == null
                    || !keys.keyIdentifier().equals(keyIdentifier)) {
                throw new SigningResultReplayUnavailableException();
            }
            return keys;
        } catch (RuntimeException unavailable) {
            throw new SigningResultReplayUnavailableException();
        }
    }
}
