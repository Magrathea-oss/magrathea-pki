# M2 X.509 Certificate-Profile Token-Ordering Boundary

## Outcome

**GREEN — domain profile canonicalization compares its closed ASCII wire-token vocabulary as semantic strings; it no longer converts tokens to UTF-8 byte arrays for ordering.** For the admitted enum tokens, `String.compareTo` preserves the prior unsigned UTF-8 order. No profile fields, canonical bytes, IDs, Gherkin text, requirement IDs, or status tags changed.

## Requirement and ownership trace

- `features/x509/subject-public-key-profile-taxonomy.feature`, `REQ-X509-SUBJECT-PUBLIC-KEY-PROFILE-004`: preserve the approved CertificateProfile v1 canonical bytes, SHA-256, and profile ID across a Java taxonomy rename.
- `CertificateProfileSpec` checks the deterministic sorted order of public-key algorithms, key usages, and extended key usages.
- `CertificateProfile.canonicalSet` now compares its closed enum-token strings directly. The profile tokens are ASCII constants, for which Java string order matches the previous unsigned UTF-8 byte order.
- The canonical JSON encoder and profile identity digest remain in their existing application/infrastructure boundaries.

## RED / GREEN evidence

- Architecture RED added `certificate_profile_sort_does_not_encode_tokens` and failed on exactly the two `StandardCharsets.UTF_8` dependencies in `CertificateProfile.compareUnsignedUtf8`: `/tmp/pki-certificate-profile-domain-encoding-red.log`, SHA-256 `05507129a155d74978ee286cd8db87220bfc25787a699e4f348193627bad1bb6`.
- Focused `CertificateProfile` JavaSpec with Java 21 profile: **3 examples passed**: `/tmp/pki-certificate-profile-domain-order-javaspec-green-final.log`, SHA-256 `195d0621c18ea98d1309042e7a63dbb238d01f06f89345dc3d7545a23b7b6829`.
- Focused taxonomy acceptance: **9 scenarios / 47 steps passed**, including the approved CertificateProfile v1 golden-bytes and ID scenario: `/tmp/pki-certificate-profile-domain-order-taxonomy-green.log`, SHA-256 `a063093c01c571c620726116ae79879c196b821b5b9469125fa26414e0164ff2`.
- Clean affected-reactor command `mvn -B clean -pl trust-engine-x509-acceptance-tests,trust-engine-architecture-tests -am test` passed **63 KMS-domain and 305 X.509-domain JavaSpec tests**, taxonomy acceptance (**9 scenarios / 47 steps**), and **20 architecture rules**: `/tmp/pki-certificate-profile-domain-order-clean-green.log`, SHA-256 `8f3306e1ab2f4742e306d6ee6447fa9e93edd6421cb0922343f3e0ac7ea255af`.
- Fresh full-root `mvn -B test -DskipITs=false` passed all **23 reactor projects**, including the profile taxonomy runner and **20 architecture rules**: `/tmp/pki-full-maven-20261020-certificate-profile-domain-order.log`, SHA-256 `67b15db6b23f674c11b1df521eb6bca4b5b14dbec8252caa3caba5990ac74b44`.
- `git diff --check` passed.

## Remaining boundary work

This removes one transient byte-encoding site only. Protocol-byte handling and the remaining manual codecs in X.509/KMS stay tracked separately; no broad domain-purity claim follows from this slice.
