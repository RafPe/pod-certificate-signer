package controller

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/go-logr/logr"
	certificatesv1 "k8s.io/api/certificates/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/client-go/tools/events"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	"github.com/rafpe/kubernetes-podcertificate-signer/internal/authority"
	"github.com/rafpe/kubernetes-podcertificate-signer/internal/outcome"
	"github.com/rafpe/kubernetes-podcertificate-signer/internal/podcertificate"
	"github.com/rafpe/kubernetes-podcertificate-signer/internal/testutil"
)

// oversizeSignerName is the spec.signerName of the requests in the oversize
// tests.
const oversizeSignerName = "example.org/oversize"

// oversizeCAPEMBytes is the size of the PEM CA certificate the oversize tests
// load. It is under the 102,400 bytes that status.certificateChain allows, so
// authority.New accepts it, and less than one leaf away from that limit, so
// every Sign refuses the chain after it created the leaf.
const oversizeCAPEMBytes = 100*1024 - 300

// countingSigner passes each Sign to the real certificate authority and
// counts the calls, so a test sees every signature, also those that end in
// an error.
type countingSigner struct {
	ca    *authority.CertificateAuthority
	calls int
}

func (s *countingSigner) Sign(cfg *podcertificate.Config) (*podcertificate.Certificate, error) {
	s.calls++
	return s.ca.Sign(cfg)
}

// oversizeCA returns a certificate authority whose self-signed CA certificate
// is padded to about oversizeCAPEMBytes of PEM.
func oversizeCA(t *testing.T) *authority.CertificateAuthority {
	t.Helper()
	pair, err := testutil.NewCA("oversize-ca", 30*24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	template := pair.Cert
	pad := func(n int) []byte {
		template.ExtraExtensions = []pkix.Extension{{
			Id:    asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 55555, 1},
			Value: bytes.Repeat([]byte{'p'}, n),
		}}
		der, err := x509.CreateCertificate(rand.Reader, template, template, pair.Key.Public(), pair.Key)
		if err != nil {
			t.Fatal(err)
		}
		return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	}
	// PEM is 4/3 of the DER plus one newline per 64 characters.
	probe := 70000
	certPEM := pad(probe)
	certPEM = pad(probe + (oversizeCAPEMBytes-len(certPEM))*3*64/(4*65))
	if d := len(certPEM) - oversizeCAPEMBytes; d < -50 || d > 50 {
		t.Fatalf("padded CA PEM is %d bytes, want about %d", len(certPEM), oversizeCAPEMBytes)
	}
	pair.CertPEM = certPEM
	crt, key, err := pair.WriteFiles(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	ca, err := authority.New(crt, key)
	if err != nil {
		t.Fatalf("authority.New: %v", err)
	}
	return ca
}

// staleOnce returns the stale copy of the request on the first request read
// after stale is set, as an informer cache does before it sees the last
// write. Every other read goes to the embedded client.
type staleOnce struct {
	client.Client
	stale *certificatesv1.PodCertificateRequest
}

func (c *staleOnce) Get(ctx context.Context, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
	if pcr, ok := obj.(*certificatesv1.PodCertificateRequest); ok && c.stale != nil {
		c.stale.DeepCopyInto(pcr)
		c.stale = nil
		return nil
	}
	return c.Client.Get(ctx, key, obj, opts...)
}

// oversizeFixture is one oversized request in a fake store and a reconciler
// that signs it with a countingSigner.
type oversizeFixture struct {
	r      *PodCertificateRequestReconciler
	signer *countingSigner
	store  client.Client
	req    ctrl.Request
	// persisted counts the status writes that reached the store.
	persisted int
}

// newOversizeFixture builds an oversizeFixture. failWrite, when not nil, is
// called for every status write with its 1-based number. A non-nil error
// fails that write, and commit says whether the write still reaches the
// store first.
func newOversizeFixture(t *testing.T, failWrite func(n int) (commit bool, err error)) *oversizeFixture {
	t.Helper()
	f := &oversizeFixture{signer: &countingSigner{ca: oversizeCA(t)}}
	pcr, pod := livePCR(t, "pod-uid", "pod-uid")
	pcr.UID = "request-uid"
	pcr.Spec.SignerName = oversizeSignerName
	writes := 0
	f.store = fake.NewClientBuilder().
		WithScheme(newTestScheme(t)).
		WithObjects(pod, pcr).
		WithStatusSubresource(&certificatesv1.PodCertificateRequest{}).
		WithInterceptorFuncs(interceptor.Funcs{
			SubResourceUpdate: func(ctx context.Context, c client.Client, sub string, obj client.Object, opts ...client.SubResourceUpdateOption) error {
				writes++
				var ferr error
				commit := true
				if failWrite != nil {
					commit, ferr = failWrite(writes)
				}
				if ferr != nil && !commit {
					return ferr
				}
				if err := c.SubResource(sub).Update(ctx, obj, opts...); err != nil {
					return err
				}
				f.persisted++
				return ferr
			},
		}).
		Build()
	f.r = &PodCertificateRequestReconciler{
		Client:        f.store,
		APIReader:     f.store,
		Signer:        f.signer,
		SignerName:    oversizeSignerName,
		Log:           logr.Discard(),
		EventRecorder: events.NewFakeRecorder(50),
	}
	f.req = ctrl.Request{NamespacedName: client.ObjectKeyFromObject(pcr)}
	return f
}

// stored returns the request as the store holds it.
func (f *oversizeFixture) stored(t *testing.T) *certificatesv1.PodCertificateRequest {
	t.Helper()
	got := &certificatesv1.PodCertificateRequest{}
	if err := f.store.Get(context.Background(), f.req.NamespacedName, got); err != nil {
		t.Fatal(err)
	}
	return got
}

// assertStoredSigningFailed fails the test unless the store holds exactly
// one Failed condition with reason SigningFailed for the oversized chain.
func assertStoredSigningFailed(t *testing.T, f *oversizeFixture) {
	t.Helper()
	got := f.stored(t)
	if n := len(got.Status.Conditions); n != 1 {
		t.Fatalf("stored conditions = %d, want 1: %+v", n, got.Status.Conditions)
	}
	c := got.Status.Conditions[0]
	if c.Type != certificatesv1.PodCertificateRequestConditionTypeFailed || c.Reason != string(outcome.SigningFailed) {
		t.Fatalf("stored condition = %s/%s, want Failed/SigningFailed", c.Type, c.Reason)
	}
	if !strings.Contains(c.Message, "more than the 102400 bytes") {
		t.Fatalf("stored message = %q, want the chain size refusal", c.Message)
	}
	if got.Status.CertificateChain != "" {
		t.Fatal("a Failed request carries a certificate chain")
	}
}

// The tests below document what the controller guarantees for a request
// whose chain with the leaf exceeds 102,400 bytes. authority.Sign creates
// the leaf and then refuses the size with a terminal SigningFailed. The
// guarantee is: the oversized status itself does not cause a retry loop,
// while a stale read or a failed status write can sign one more time.
// The SigningFailed counter moves only when the Failed status persists, so
// it cannot see the extra signature.

// Repeated reconciles with a fresh read of the request sign it once. The
// first reconcile stores Failed. Later reconciles see the terminal request
// and do not sign again.
func TestOversizeChainSignsOnceWithFreshReads(t *testing.T) {
	f := newOversizeFixture(t, nil)
	before := outcomeCount(outcome.Failed, outcome.SigningFailed)

	for i := 1; i <= 3; i++ {
		if _, err := f.r.Reconcile(context.Background(), f.req); err != nil {
			t.Fatalf("reconcile %d: %v", i, err)
		}
	}

	assertStoredSigningFailed(t, f)
	if f.signer.calls != 1 {
		t.Errorf("signer calls = %d, want 1", f.signer.calls)
	}
	if f.persisted != 1 {
		t.Errorf("persisted status writes = %d, want 1", f.persisted)
	}
	if d := outcomeCount(outcome.Failed, outcome.SigningFailed) - before; d != 1 {
		t.Errorf("SigningFailed counter delta = %v, want 1", d)
	}
}

// A reconcile that reads a stale Pending copy after Failed was stored signs
// the request a second time. Its status write conflicts, the live re-read
// shows the terminal Failed, and the second outcome is discarded. One Failed
// status is stored and counted for two signatures.
func TestOversizeChainSignsAgainOnStaleRead(t *testing.T) {
	f := newOversizeFixture(t, nil)
	pending := f.stored(t)
	cache := &staleOnce{Client: f.store}
	f.r.Client = cache
	before := outcomeCount(outcome.Failed, outcome.SigningFailed)

	for i := 1; i <= 3; i++ {
		if i == 2 {
			cache.stale = pending
		}
		if _, err := f.r.Reconcile(context.Background(), f.req); err != nil {
			t.Fatalf("reconcile %d: %v", i, err)
		}
	}

	assertStoredSigningFailed(t, f)
	if f.signer.calls != 2 {
		t.Errorf("signer calls = %d, want 2", f.signer.calls)
	}
	if f.persisted != 1 {
		t.Errorf("persisted status writes = %d, want 1", f.persisted)
	}
	if d := outcomeCount(outcome.Failed, outcome.SigningFailed) - before; d != 1 {
		t.Errorf("SigningFailed counter delta = %v, want 1", d)
	}
}

// A first status write that fails transiently requeues the request.
//
// When the failed write did not reach the store, the next reconcile reads a
// Pending request and signs again: two signatures, one stored and counted
// Failed.
//
// When the write reached the store and only the response was lost, the next
// reconcile reads the terminal request and does not sign again: one
// signature, one stored Failed, and the counter does not move, because the
// reconcile that wrote Failed saw an error.
func TestOversizeChainAfterFailedStatusWrite(t *testing.T) {
	unavailable := apierrors.NewServiceUnavailable("etcd is unavailable")
	cases := []struct {
		name          string
		commit        bool
		wantCalls     int
		wantPersisted int
		wantCounted   float64
	}{
		{name: "write not committed", commit: false, wantCalls: 2, wantPersisted: 1, wantCounted: 1},
		{name: "write committed, response lost", commit: true, wantCalls: 1, wantPersisted: 1, wantCounted: 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newOversizeFixture(t, func(n int) (bool, error) {
				if n == 1 {
					return tc.commit, unavailable
				}
				return true, nil
			})
			before := outcomeCount(outcome.Failed, outcome.SigningFailed)

			_, err := f.r.Reconcile(context.Background(), f.req)
			if !errors.Is(err, unavailable) {
				t.Fatalf("reconcile 1 error = %v, want the transient write error", err)
			}
			for i := 2; i <= 3; i++ {
				if _, err := f.r.Reconcile(context.Background(), f.req); err != nil {
					t.Fatalf("reconcile %d: %v", i, err)
				}
			}

			assertStoredSigningFailed(t, f)
			if f.signer.calls != tc.wantCalls {
				t.Errorf("signer calls = %d, want %d", f.signer.calls, tc.wantCalls)
			}
			if f.persisted != tc.wantPersisted {
				t.Errorf("persisted status writes = %d, want %d", f.persisted, tc.wantPersisted)
			}
			if d := outcomeCount(outcome.Failed, outcome.SigningFailed) - before; d != tc.wantCounted {
				t.Errorf("SigningFailed counter delta = %v, want %v", d, tc.wantCounted)
			}
		})
	}
}
