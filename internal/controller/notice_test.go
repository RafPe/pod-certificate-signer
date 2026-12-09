package controller

import (
	"context"
	"errors"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"

	"github.com/go-logr/logr"
	certificatesv1 "k8s.io/api/certificates/v1"
	corev1 "k8s.io/api/core/v1"
	eventsv1 "k8s.io/api/events/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/runtime"
	kubefake "k8s.io/client-go/kubernetes/fake"
	clienttesting "k8s.io/client-go/testing"
	"k8s.io/client-go/tools/events"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	"github.com/rafpe/kubernetes-podcertificate-signer/internal/outcome"
	"github.com/rafpe/kubernetes-podcertificate-signer/internal/podcertificate"
)

// configSigner returns stubCert with the configuration it was asked to sign,
// so the notices that NewConfig attached reach Reconcile as they would with
// the real authority.
type configSigner struct{ name string }

func (s *configSigner) Sign(cfg *podcertificate.Config) (*podcertificate.Certificate, error) {
	cert := stubCert()
	cert.Config = cfg
	return cert, nil
}

// shortNameRequest returns a request whose san annotation is a short name, so
// its certificate carries a ShortIdentityDeprecated notice with the default
// flags.
func shortNameRequest(t *testing.T) (*certificatesv1.PodCertificateRequest, *corev1.Pod) {
	t.Helper()
	pcr, pod := livePCR(t, "pod-uid", "pod-uid")
	pcr.UID = "request-uid"
	pcr.Spec.SignerName = "example.org/signer"
	pcr.Spec.UnverifiedUserAnnotations = map[string]string{"example.org/signer-san": "mypod.ns.svc"}
	return pcr, pod
}

func reconcileShortName(t *testing.T, cl client.Client, pcr *certificatesv1.PodCertificateRequest, rec events.EventRecorder) error {
	t.Helper()
	r := &PodCertificateRequestReconciler{
		Client: cl, APIReader: cl, Log: logr.Discard(),
		Signer: &configSigner{name: pcr.Spec.SignerName}, SignerName: pcr.Spec.SignerName, EventRecorder: rec,
	}
	_, err := r.Reconcile(context.Background(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(pcr)})
	return err
}

func drain(rec *events.FakeRecorder) []string {
	var out []string
	for {
		select {
		case e := <-rec.Events:
			out = append(out, e)
		default:
			return out
		}
	}
}

// statusCheckingRecorder wraps a FakeRecorder. When the recorder is called for
// a ShortIdentityDeprecated notice, it reads the request through the client and
// records whether the Issued condition is already stored at that moment.
type statusCheckingRecorder struct {
	*events.FakeRecorder
	t            *testing.T
	cl           client.Client
	key          client.ObjectKey
	issuedAtCall bool
	noticeCalled bool
}

func (r *statusCheckingRecorder) Eventf(regarding, related runtime.Object, eventtype, reason, action, note string, args ...any) {
	if reason == string(outcome.ShortIdentityDeprecated) {
		r.noticeCalled = true
		stored := &certificatesv1.PodCertificateRequest{}
		if err := r.cl.Get(context.Background(), r.key, stored); err != nil {
			r.t.Errorf("get at notice call: %v", err)
		}
		for _, c := range stored.Status.Conditions {
			if c.Type == certificatesv1.PodCertificateRequestConditionTypeIssued {
				r.issuedAtCall = true
			}
		}
	}
	r.FakeRecorder.Eventf(regarding, related, eventtype, reason, action, note, args...)
}

// The ShortIdentityDeprecated Warning describes an issued certificate. The
// controller calls the recorder for it after the Issued status is stored and
// after the recorder call for the Issued event. This test checks the recorder
// call order and the stored status at the call; it says nothing about the
// order in which the API server receives the events, which the asynchronous
// recorder does not keep.
func TestShortIdentityNoticeFollowsPersistedIssue(t *testing.T) {
	pcr, pod := shortNameRequest(t)
	cl := fake.NewClientBuilder().WithScheme(newTestScheme(t)).WithObjects(pcr, pod).
		WithStatusSubresource(&certificatesv1.PodCertificateRequest{}).Build()
	rec := &statusCheckingRecorder{FakeRecorder: events.NewFakeRecorder(10), t: t, cl: cl, key: client.ObjectKeyFromObject(pcr)}

	if err := reconcileShortName(t, cl, pcr, rec); err != nil {
		t.Fatalf("Reconcile() error = %v", err)
	}
	if !rec.noticeCalled {
		t.Fatal("the recorder was not called for a ShortIdentityDeprecated notice")
	}
	if !rec.issuedAtCall {
		t.Error("the Issued condition was not stored when the recorder was called for the notice")
	}
	got := drain(rec.FakeRecorder)
	if len(got) != 2 {
		t.Fatalf("recorder calls = %q, want the Issued event and then one ShortIdentityDeprecated warning", got)
	}
	if !strings.Contains(got[0], string(outcome.CertificateIssued)) {
		t.Errorf("first recorder call = %q, want the Issued event", got[0])
	}
	if !strings.Contains(got[1], corev1.EventTypeWarning+" "+string(outcome.ShortIdentityDeprecated)) ||
		!strings.Contains(got[1], `"mypod.ns.svc"`) {
		t.Errorf("second recorder call = %q, want a ShortIdentityDeprecated warning that names mypod.ns.svc", got[1])
	}
}

// When the Issued status write fails, no certificate was recorded, so the
// notice must not claim one.
func TestShortIdentityNoticeNotSentWhenStatusWriteFails(t *testing.T) {
	pcr, pod := shortNameRequest(t)
	cl := fake.NewClientBuilder().WithScheme(newTestScheme(t)).WithObjects(pcr, pod).
		WithStatusSubresource(&certificatesv1.PodCertificateRequest{}).
		WithInterceptorFuncs(interceptor.Funcs{
			SubResourceUpdate: func(context.Context, client.Client, string, client.Object, ...client.SubResourceUpdateOption) error {
				return apierrors.NewBadRequest("status rejected")
			},
		}).Build()
	rec := events.NewFakeRecorder(10)

	if err := reconcileShortName(t, cl, pcr, rec); err == nil {
		t.Fatal("Reconcile() error = nil, want the status write error")
	}
	for _, e := range drain(rec) {
		if strings.Contains(e, string(outcome.ShortIdentityDeprecated)) {
			t.Errorf("event %q recorded, want no ShortIdentityDeprecated warning after a failed status write", e)
		}
	}
}

// The recorder sends events asynchronously. When the API rejects every event
// write, the request is still issued, and Reconcile still succeeds. The test
// runs in a synctest bubble, so synctest.Wait returns once the broadcaster
// goroutines have sent the events and are blocked in their retry wait.
func TestShortIdentityNoticeEventFailureDoesNotChangeIssuance(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		pcr, pod := shortNameRequest(t)
		scheme := newTestScheme(t)
		cl := fake.NewClientBuilder().WithScheme(scheme).WithObjects(pcr, pod).
			WithStatusSubresource(&certificatesv1.PodCertificateRequest{}).Build()

		var rejectedNotice atomic.Bool
		clientset := kubefake.NewClientset()
		clientset.PrependReactor("create", "events", func(action clienttesting.Action) (bool, runtime.Object, error) {
			if create, ok := action.(clienttesting.CreateAction); ok {
				if ev, ok := create.GetObject().(*eventsv1.Event); ok && ev.Reason == string(outcome.ShortIdentityDeprecated) {
					rejectedNotice.Store(true)
				}
			}
			return true, nil, errors.New("event write rejected")
		})
		broadcaster := events.NewBroadcaster(&events.EventSinkImpl{Interface: clientset.EventsV1()})
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		if err := broadcaster.StartRecordingToSinkWithContext(ctx); err != nil {
			t.Fatalf("StartRecordingToSinkWithContext: %v", err)
		}
		defer broadcaster.Shutdown()
		rec := broadcaster.NewRecorder(scheme, "test")

		if err := reconcileShortName(t, cl, pcr, rec); err != nil {
			t.Fatalf("Reconcile() error = %v, want nil although event writes fail", err)
		}
		stored := &certificatesv1.PodCertificateRequest{}
		if err := cl.Get(t.Context(), client.ObjectKeyFromObject(pcr), stored); err != nil {
			t.Fatalf("get: %v", err)
		}
		if len(stored.Status.Conditions) != 1 || stored.Status.Conditions[0].Type != certificatesv1.PodCertificateRequestConditionTypeIssued {
			t.Fatalf("conditions = %+v, want one Issued condition", stored.Status.Conditions)
		}
		synctest.Wait()
		if !rejectedNotice.Load() {
			t.Error("no write of the ShortIdentityDeprecated event was rejected, so the test did not exercise a failed notice write")
		}
	})
}
