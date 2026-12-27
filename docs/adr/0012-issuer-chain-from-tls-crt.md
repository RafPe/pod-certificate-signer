---
status: accepted
date: 2026-12-27
decision-makers: RafPe
---

# Return the issuer chain from `tls.crt`, and bound it by validity

Status note: the maintainer accepted the decision on 2026-12-27.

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

1. **Input.** The signer reads `tls.crt` and `tls.key` once per load, at most
   256 KiB each. Every PEM block must decode and be complete. `pem.Decode`
   skips a damaged block, so the signer counts the block markers to find one.
   A block with the label `X509 CERTIFICATE` or `TRUSTED CERTIFICATE` is
   refused. OpenSSL reads these labels as certificates, and Go skips them.
   Other blocks are ignored. At most 8 certificates may follow the signing CA.
2. **Order.** Each certificate must name the next one as its issuer
   (`RawIssuer` equal to the `RawSubject` of the next one) and be signed by
   it. A signature alone is not enough: two issuers can share a key, and a
   verifier finds the issuer by name. A file out of order, or with a
   certificate from another hierarchy, is refused. A cross-signed issuer has
   the name and key of the original, so it loads.
3. **Repeats and roots.** A certificate that repeats an earlier one (same DER)
   is refused (RFC 5280, section 6.1). A certificate after a self-signed root
   is refused. A self-signed signing CA must be the only certificate. Go does
   not check SHA-1 signatures, so the signer checks a SHA-1 self-signature
   itself, to recognise a legacy root. A CA renewed under the same name with a
   new key is not a root.
4. **Validity.** Each certificate must be valid now. The `notBefore` check has
   the same 5-minute clock skew tolerance as the signing CA. This applies to
   the signing CA, to each issuer, and to a self-signed root at the end of the
   file. The tolerance has an effect: an issuer whose `notBefore` is less than
   5 minutes in the future loads and signs at once, and verifiers reject those
   chains until that time.
5. **Refusal.** At startup a refused file stops the signer. On a reload the
   signer keeps the last good CA, chain, expiry and fingerprint and records a
   failed reload.
6. **Output.** `certificateChain` holds the leaf, the signing CA and its
   issuers. A self-signed root at the end of the file is not returned.
   Verifiers hold the root as their trust anchor. Sign checks each link of the
   chain that it returns. A broken link is a terminal `SigningFailed`.
7. **Size.** Kubernetes accepts at most 102,400 bytes in
   `status.certificateChain`. The API server refuses a larger status, and the
   controller treats that refusal as transient and signs again on each retry.
   So the signer refuses a CA and issuer chain that alone exceed the limit at
   load, and Sign refuses a chain with the leaf that exceeds it with a terminal
   `SigningFailed`. Sign returns this error before the controller writes the
   status, so the oversized status itself does not cause a retry loop. Sign
   creates the leaf before the size check. Thus a stale read of the request or
   a failed status write can still make the controller sign the request again.
8. **Lifetime.** The leaf `notAfter` is not later than the earliest
   `notAfter` of all certificates in `tls.crt`, the root included. A request
   that would end later is refused with `ErrCASignerUnusable` and requeued.
   This is the behavior that already applied to the signing CA.
9. **Metric.** `ca_expiration_timestamp_seconds` reports that earliest
   `notAfter`. The existing expiry alert then also covers the intermediates.

A file with only the signing CA, or the signing CA and its root, gives the
same output as before: the leaf, then the CA.

The decision also adds two ways to find a refused file before a rollout:

- **Check mode.** The flag `--check-ca` calls `authority.New` on the files of
  `--ca-cert-path` and `--ca-key-path`. This is the same load code as the
  startup. The mode prints each certificate and the result, and exits with 0
  when the signer accepts the files and 1 when it refuses them. Exit code 0
  does not show that the chain covers the requested lifetimes. The mode prints
  the earliest expiry for that comparison. It does not contact the Kubernetes
  API. Like the load, it does not check path length, name constraints or
  policies.
- **Pre-upgrade hook.** The chart value `signer.ca.preUpgradeCheck.enabled`
  adds a Helm `pre-upgrade` Job that runs the check mode on the same CA files
  as the Deployment. A failed Job stops `helm upgrade` before the Deployment
  changes. The hook is off by default. Argo CD maps a `pre-upgrade` hook to
  `PreSync`, which also runs at the first install, when the CA Secret can be
  absent.

## Consequences

- A verifier that trusts only the root can verify the leaf of a three-level
  hierarchy.
- **Breaking change.** A `tls.crt` that `main` before this change and release
  3.2.1 accept can now be refused. Examples: a file with an expired or
  not-yet-valid intermediate, a certificate out of order or from another
  hierarchy, a repeated certificate or a damaged PEM block after the signing
  CA. Those releases read only the first certificate. Not every such file
  produced chains that verifiers reject: a verifier that trusts the signing CA
  directly, for example through the `ClusterTrustBundle`, accepted the leaves.
  After the upgrade the signer stops at startup with such a file. A running
  signer keeps its last good CA on a reload, but a new pod of the rollout has
  none. Operators must check every certificate in `tls.crt` before the
  rollout. The release is a major version for this reason.
- **A refused file keeps the last good CA until a restart.** A running replica
  keeps the last good CA on a reload. It reloads after each file event and
  every 60 seconds. The last good CA does not change while reloads fail.
  Issuance stops for a request when the remaining time of the earliest
  certificate in that CA is shorter than the requested lifetime. The request
  then requeues with `CASignerUnusable`, also while `/readyz` passes. The
  expiry gauge shows the remaining time. When a replica has 3 consecutive
  failed attempts and its first failure is at least 10 minutes old, its
  `/readyz` fails. Each replica counts its own attempts, and each replica
  reads the same file. The chart's PodDisruptionBudget has
  `unhealthyPodEvictionPolicy: AlwaysAllow`, and a pod that is not Ready does
  not count as healthy. Thus a node drain can then evict every replica. Each
  new pod reads the refused file and stops at startup. With no running pod,
  the `podcertificatesigner_ca_*` series disappear, and the threshold alerts
  in the operations guide return no data. The guide adds an `absent()` alert
  and a runbook warning for this state.
- When an intermediate expires before the signing CA, issuance stops earlier
  than before. Requests requeue with `CASignerUnusable` until the CA is
  rotated. The expiry gauge shows this in advance.
- The signer checks each link, not the path. It does not check name
  constraints, policy constraints or path length in `tls.crt`. An issuer
  without a key usage extension passes the link check. A verifier that trusts
  only the root checks these constraints and can reject a leaf that the signer
  issued, for example under an intermediate with path length 0 or with a name
  constraint that excludes the SPIFFE trust domain. A verifier that trusts the
  signing CA directly does not see the issuers and accepts the leaf. Unit
  tests record this behavior. Refusing such chains at load is a separate
  compatibility decision.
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
- **Keep the old input contract and make the checks opt-in.** A minor release
  would then not refuse any file that 3.2.1 accepts. A verifier that trusts
  only the root would still get broken chains by default. This change is a
  major release with the checks on by default instead.
- **Compare names only after normalization.** Some verifiers compare
  distinguished names after normalization. Go compares the raw bytes, so the
  signer does the same. An issuer whose name differs only in its encoding is
  refused.
- **Validate the chain with `x509.Verify` against the root.** The signer often
  has no root: `tls.crt` may end at the intermediate. A link check with
  `CheckSignatureFrom` and an explicit validity check work with or without the
  root.

## More Information

- Pull request: [#224](https://github.com/RafPe/pod-certificate-signer/pull/224).
- Operator documentation: "Intermediate CAs" in
  [docs/configuration.md](../configuration.md#intermediate-cas).
- Runbook: "A refused `tls.crt` keeps the last good CA until a restart" in
  [docs/operations.md](../operations.md#a-refused-tlscrt-keeps-the-last-good-ca-until-a-restart).
