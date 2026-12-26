# Security policy
Report vulnerabilities privately to the maintainers. SmartHardwareGuard fails closed: an unauthenticated,
replayed, stale, unknown-measurement, or unavailable-backend quote yields no token. Hardening history is in
BATTLE_RECORD.md (SEC-01..03, PRIV-04). Production requires asymmetric evidence signing and real TPM/SEV backends.
