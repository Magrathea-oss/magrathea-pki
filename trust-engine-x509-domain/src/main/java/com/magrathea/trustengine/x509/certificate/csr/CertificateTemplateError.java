package com.magrathea.trustengine.x509.certificate.csr;

/** Domain failures raised while applying certificate-template constraints. */
public sealed abstract class CertificateTemplateError extends RuntimeException {

    private CertificateTemplateError(String message) { super(message); }

    public static final class SubjectDoesNotMatchProfileConstraints extends CertificateTemplateError {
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
