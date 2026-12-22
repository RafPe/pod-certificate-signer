---
status: accepted
date: 2026-12-22
decision-makers: RafPe
---

# Issue leaf certificates for ML-DSA public keys

Status note: the maintainer accepted the decision on 2026-12-22.

## Context and Problem Statement

Kubernetes 1.38 can generate ML-DSA keys for projected pod certificates.
The signer currently denies these requests with `UnsupportedKeyType`.
[Issue #228](https://github.com/RafPe/pod-certificate-signer/issues/228)
asks for these workloads to use the existing CA.

## Decision

Accept MLDSA44, MLDSA65 and MLDSA87 subject keys that Go's X.509 parser
recognizes in an admitted request. Apply the same identity checks and lifetime
limits as for other leaf keys. Set only `digitalSignature` in the key usage
extension because ML-DSA signs messages and cannot encipher keys.

## Alternatives

Keeping the denial would prevent workloads from using these keys. A separate
signer flag would add a second algorithm policy. The workload selects the
algorithm with the `keyType` of its `podCertificate` projection. The
`PodCertificateMLDSA` gate is a prerequisite for a new pod projection with an
ML-DSA key and for the kubelet that generates the key. The signer accepts the
supported key families in an admitted request and has no separate algorithm
policy. The decision adds no signer flag.

## Consequences

An eligible request that previously received a denial can now reach the CA.
The CA continues to sign with its existing key. The leaf key alone does not
make the chain post-quantum. Workloads and peers must support the selected
algorithm. Kubernetes 1.37 continues to reject these key types at admission.
Kubernetes 1.38 checks the gate for pods, not for PodCertificateRequest
objects. A client that is authorized to create a PodCertificateRequest can
send a request with a valid ML-DSA stub CSR to the signer also when the gate
is off.
