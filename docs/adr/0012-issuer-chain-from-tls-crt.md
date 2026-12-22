---
status: proposed
date: 2026-12-22
decision-makers: RafPe
---

# Return the issuer chain from `tls.crt`, and bound it by validity

## Context and Problem Statement

The signer returned a `certificateChain` with two certificates: the leaf and
the signing CA. Many deployments use a three-level hierarchy: a root, an
intermediate and an issuing CA. A verifier that trusts only the root cannot
build a path from that chain. The issuing CA does not chain to the root
without the intermediate.

cert-manager writes `tls.crt` with the issuing CA first and its issuers after
it. The signer read only the first certificate and ignored the rest.

Each certificate after the signing CA is a new input that the signer copies
into every issued chain. A wrong or expired certificate there breaks every
workload, and the signer still reports healthy. A leaf that outlives an
intermediate fails verification for the rest of its lifetime.

## Decision

The signer reads every certificate in `tls.crt` and treats the file as the
issuer chain of the signing CA. Code: `parseIssuerChain` and `Sign` in
`internal/authority/authority.go`.

1. **Order.** Each certificate must be signed by the next one. A file out of
   order, or with a certificate from another hierarchy, is refused.
2. **Validity.** Each certificate must be valid now. The `notBefore` check has
   the same 5-minute clock skew tolerance as the signing CA. This applies to
   the signing CA, to each issuer, and to a self-signed root at the end of the
   file.
3. **Refusal.** At startup a refused file stops the signer. On a reload the
   signer keeps the last good CA and chain and records a failed reload.
4. **Output.** `certificateChain` holds the leaf, the signing CA and its
   issuers. A self-signed root at the end of the file is not returned.
   Verifiers hold the root as their trust anchor. Sign checks each link of the
   chain that it returns. A broken link is a terminal `SigningFailed`.
5. **Lifetime.** The leaf `notAfter` is not later than the earliest
   `notAfter` of all certificates in `tls.crt`, the root included. A request
   that would end later is refused with `ErrCASignerUnusable` and requeued.
   This is the behavior that already applied to the signing CA.
6. **Metric.** `ca_expiration_timestamp_seconds` reports that earliest
   `notAfter`. The existing expiry alert then also covers the intermediates.

A file with only the signing CA, or the signing CA and its root, gives the
same output as before: the leaf, then the CA.

## Consequences

- A verifier that trusts only the root can verify the leaf of a three-level
  hierarchy.
- A `tls.crt` that was accepted before can now be refused: a file with an
  expired or not-yet-valid issuer, or a file with certificates out of order.
  Such a file produced chains that verifiers reject, so the refusal moves a
  silent failure to startup or to a failed reload.
- When an intermediate expires before the signing CA, issuance stops earlier
  than before. Requests requeue with `CASignerUnusable` until the CA is
  rotated. The expiry gauge shows this in advance.
- The signer does not check name constraints, policy constraints or path
  length in `tls.crt`. Verifiers still check them.
- A root that is not in `tls.crt` is not checked. The signer has no copy of
  it.

## Alternatives Considered

- **Keep the two-certificate chain.** Operators would have to distribute the
  intermediate to every verifier, next to the root. Verifiers outside the
  cluster often accept only a root as configuration.
- **Issue a shorter leaf instead of a refusal.** The signer could cut
  `notAfter` to the earliest chain `notAfter`. A workload would then get a
  certificate shorter than it asked for, without a signal. The signer
  already refuses a lifetime past the signing CA. The same rule for the
  issuers keeps one behavior and one alert.
- **Check validity only in `Sign`.** A reload would then accept an expired
  intermediate and replace a good chain with it. The check in `load` keeps the
  last good chain.
- **Leave the root out of the lifetime bound.** The root is not returned, so
  the bound could cover only the returned chain. A verifier also rejects a
  path when its root has expired. When the root is in `tls.crt`, the signer
  includes it.
- **Validate the chain with `x509.Verify` against the root.** The signer often
  has no root: `tls.crt` may end at the intermediate. A link check with
  `CheckSignatureFrom` and an explicit validity check work with or without the
  root.

## More Information

- Pull request: [#224](https://github.com/RafPe/pod-certificate-signer/pull/224).
- Operator documentation: "Intermediate CAs" in
  [docs/configuration.md](../configuration.md#intermediate-cas).
