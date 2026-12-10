# M2 X.509 CSR Input-Command Cleanup

## Outcome

**Dead domain type removed; no requirements or runtime behavior changed.** `CsrParsingRequest` was an unused domain record carrying raw PEM/DER bytes. Repository-wide source-reference inspection found no production, test, or feature caller. The actual parse boundary already uses application `ParseCsrCommand`/`CsrParsingPort`, implemented by infrastructure `JcaCsrParserAdapter`. The unused domain record was deleted rather than retained as a compatibility shim.

Type classification: `ParseCsrCommand` is an application command; `CsrParsingPort` is an application input port; `JcaCsrParserAdapter` is an infrastructure parser; `CsrParsingRequest` was a dead, incorrectly owned duplicate. No aggregate identity, lifecycle, consistency, or invariant was attached to the dead type.

## Trace and status

The relevant executable source is `features/x509/csr-handling.feature` (SHA-256 `cb58318167556a499ff4ed22760a37efe05017b63db5d508384c4eae2d720507`). No Gherkin text, requirement declaration, or status tag changed. In particular, `REQ-X509-CSR-HANDLING-001` remains `@partial`; this cleanup does not claim that its production parser behavior is fully validated.

## RED/GREEN evidence

Added architecture rule `x509_csr_input_command_is_not_a_domain_type` before removing the dead type. The RED run reported **18 rules, 1 failure**: domain class `com.magrathea.trustengine.x509.certificate.csr.CsrParsingRequest` violated the rule.

- RED log: `/tmp/pki-csr-input-command-red.log`
- SHA-256: `e23c9a8e3005233b35cddfe46fe7ea91fd28b6f1c83f819e0c16e0457524e5d5`

After deleting the type and cleaning `trust-engine-x509-domain/target` to avoid stale Maven compiler output, the focused command passed:

```text
mvn -B -pl trust-engine-x509-acceptance-tests,trust-engine-architecture-tests -am test \
  -Dtest=X509CertificateCsrCucumberTest,ArchitectureRulesTest \
  -Dsurefire.failIfNoSpecifiedTests=false
```

- Existing implemented CSR acceptance coverage: **6 scenarios / 38 steps passed**.
- Architecture: **18 tests/rules, 0 failures/errors/skips**.
- GREEN log: `/tmp/pki-csr-input-command-green.log`
- SHA-256: `239a6ab1afa62a8e7d22e09aec5f2ae4f98b3caf9044eb08761f7debbc5816dc`

The feature remains the source of truth; this static boundary guard and existing acceptance run do not close partial or otherwise unvalidated CSR requirements.
