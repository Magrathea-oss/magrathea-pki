package com.magrathea.trustengine.kms.signing.journal;

import com.magrathea.trustengine.kms.signing.SigningRequestBinding;

public record ReserveSigningCommand(SigningRequestBinding binding) {
    public ReserveSigningCommand {
        java.util.Objects.requireNonNull(binding, "binding");
    }
}
