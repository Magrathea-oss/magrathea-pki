# Resume capsule — 0072-magnonce-authority-strict-parsing

- Commit `5ab27429b225666a2c8c95bf6d52ee79aa51a7c1`; tree `2f6cc1308981714179fc2fa3d0c14bf8dd1d949c`; ADR 0013 / REQ-KMS-ENCRYPTION-005 case 24.
- Behavior: strict canonical MAGNONCE v1 authority parsing with bounded pre-extraction validation, defensive ownership, domain-separated checksum verification, exact strict UTF-8 without normalization, canonical boundaries and stable non-echoing rejection.
- Existing subject: no describe/generation required.
- Verified: JavaSpec/Maven baseline 58/58; missing-member compilation RED; first/final selected 1/1; subject 2/2; domain/Maven 59/59; zero pending; BUILD SUCCESS. RED report was not emitted and is not claimed.
- Registry warning: runtime `e173ee8606117faa8c98e39f2a851f2206b1505f9e1b60cb68e039bd33ad057d` differs from metadata/handoff `e18c268c80292aed3a9b410b6a8298c07dc338d634cc9c36d2884b7ca9e063d5`; preserve `valuesAgree=false`.
- Trace warning: duration `PT21M01.042S` with largest gap `PT9M59.145S` before event 153; no missing action inferred.
- Partition: `kms-aes-gcm-vocabulary`; co-partition with 0063–0071.
- Next: independent curator review. Do not claim complete case 24 or broader filename, state, filesystem, custody, orchestration, provider, application or persistence behavior.
