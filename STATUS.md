# STATUS — honest build state
A working, tested **prototype** of sf-smarthardwareguard, hardened through a single-model composed battle and
validated against the real iaiso-governor.

**Verified here (reproducible):** pytest 19/19; 600-iteration chaos fuzz (no illegitimate token ever issued);
`selftest` ALL ENFORCED; live governor spine (valid→granted, forged→fail-closed); offline evidence verify;
wheel builds clean.

**NOT done:** the private-stack sprint-battle certification (sprintcouncil/SmartForge/gravitywell/atlasforge +
model backend are absent). The council draft it was built from is audit-flagged not-build-ready. No real
TPM/SEV hardware test (stub backend only), no calibration, no production security review.

**Production gaps (by design, documented):** real TPM2 / SEV-SNP backends; asymmetric evidence signing
(Sigstore/cosign) so auditors verify from a public key; an operator key-management story for the reference and
signing keys; off-host audit. The prototype's interfaces are shaped for all of these.
