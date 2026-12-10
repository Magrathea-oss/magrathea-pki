package com.magrathea.trustengine.application.x509.certificate.csr;

/** Typed failures exposed by the application CSR parsing, validation, and template ports. */
public sealed abstract class CsrError extends RuntimeException {

    protected CsrError(String message) { super(message); }

    public static final class ProfileUnavailable extends CsrError {
        public ProfileUnavailable() { super("Admitted CSR proof profile is unavailable"); }
    }

    public static final class UnsupportedAlgorithm extends CsrError {
        private final String algorithm;
        public UnsupportedAlgorithm(String algorithm) {
            super("Unsupported algorithm: " + algorithm);
            this.algorithm = algorithm;
        }
        public String algorithm() { return algorithm; }
    }

    public static final class MissingRequiredAttribute extends CsrError {
        private final String attributeName;
        public MissingRequiredAttribute(String attributeName) {
            super("Missing required attribute: " + attributeName);
            this.attributeName = attributeName;
        }
        public String attributeName() { return attributeName; }
    }

    public static final class SignatureMismatch extends CsrError {
        public SignatureMismatch() { super("Signature mismatch"); }
    }

    public static final class SubjectDoesNotMatchProfileConstraints extends CsrError {
        private final String subject;
        private final String constraint;
        public SubjectDoesNotMatchProfileConstraints(String subject, String constraint) {
            super("Subject '" + subject + "' does not match profile constraints: " + constraint);
            this.subject = subject;
            this.constraint = constraint;
        }
        public String subject() { return subject; }
        public String constraint() { return constraint; }
    }
}
