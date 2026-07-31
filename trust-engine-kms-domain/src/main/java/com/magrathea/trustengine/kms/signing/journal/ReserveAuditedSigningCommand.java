package com.magrathea.trustengine.kms.signing.journal;

import com.magrathea.trustengine.kms.signing.SigningRequestBinding;
import java.time.Instant;

public record ReserveAuditedSigningCommand(SigningRequestBinding binding, Instant initialRequestTime) {
    public ReserveAuditedSigningCommand {
        java.util.Objects.requireNonNull(binding, "binding");
        java.util.Objects.requireNonNull(initialRequestTime, "initialRequestTime");
    }
}
