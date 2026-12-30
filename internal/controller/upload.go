// Copyright 2026 Stefan Prodan.
// SPDX-License-Identifier: AGPL-3.0

package controller

import (
	"cmp"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"slices"
	"strings"
	"time"

	authv1 "k8s.io/api/authentication/v1"
	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/certwatcher"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/controlplaneio-fluxcd/flux-scanner/internal/scanner"
)

// On its two routes the endpoint can answer 400 InvalidRequest (invalid
// digest or platform), 401 Unauthorized, 403 Forbidden, 429 TooManyRequests,
// 502 ScannerUnavailable, or 503 NotLeader or Internal (API or cache error).
// A response received from the scanner is passed through unchanged.
const (
	// ReasonUnauthorized means the request lacks a valid upload token bound to a pod.
	ReasonUnauthorized = "Unauthorized"

	// ReasonForbidden means no active SBOM Job needs the request.
	// The answer is 403, which the sbom command takes as final.
	ReasonForbidden = "Forbidden"

	// ReasonNotLeader is the reason of a request that reaches a replica
	// of the controller that is not the leader. The answer is 503.
	ReasonNotLeader = "NotLeader"

	// ReasonTooManyRequests is the reason of a request that comes while
	// as many requests are served as the endpoint takes. The answer is 429.
	ReasonTooManyRequests = "TooManyRequests"

	// ReasonScannerUnavailable is the reason of a request that could not
	// be passed to the scanner. The answer is 502.
	ReasonScannerUnavailable = "ScannerUnavailable"
)

const (
	// uploadRequestsPerJob allows a retry to arrive before the previous request ends.
	uploadRequestsPerJob = 2

	// uploadRetryAfter is the Retry-After header, in seconds,
	// of the answers that ask to try again.
	uploadRetryAfter = "5"

	// uploadRefusalTimeout is the time a request has until it is let
	// through to the scanner: every request has it, whatever its path and
	// its method, so the body of a request that is refused is not waited
	// for longer.
	uploadRefusalTimeout = 10 * time.Second

	// uploadHeaderTimeout is the time a client has to send the header
	// of a request.
	uploadHeaderTimeout = 10 * time.Second

	// uploadMaxHeaderBytes is the size limit of the header of a request.
	uploadMaxHeaderBytes = 64 << 10

	// uploadIdleTimeout is the time a connection is kept between two
	// requests.
	uploadIdleTimeout = time.Minute

	// uploadSBOMTimeout is the time the upload of an SBOM has, from its
	// header to the end of its answer: the body, and the write of the
	// scanner to its volume.
	uploadSBOMTimeout = 5 * time.Minute

	// uploadLookupTimeout is the time a batch of Java lookups has.
	uploadLookupTimeout = time.Minute

	// uploadShutdownTimeout is the time the requests that are
	// served have to end when the controller stops.
	uploadShutdownTimeout = 10 * time.Second

	// uploadDialTimeout is the time a connection to the scanner has to
	// open.
	uploadDialTimeout = 5 * time.Second

	// uploadContinueTimeout is the time the scanner has to say whether
	// it takes an upload, before the body is sent to it anyway.
	uploadContinueTimeout = 10 * time.Second
)

// UploadServer forwards SBOM uploads and Java lookups from active Jobs to the
// leader's scanner. Its request limit allows for Jobs still running after a
// concurrency decrease or a controller restart.
type UploadServer struct {
	// Addr is the address the server listens on, such as :9292.
	Addr string

	// CertWatcher enables HTTPS and pod-bound upload tokens when set.
	CertWatcher *certwatcher.CertWatcher

	// Listener is used in place of Addr when it is set. It is for tests.
	Listener net.Listener

	// ScannerURL is the address of the API of the scanner.
	ScannerURL *url.URL

	// Jobs provides the cached client and Job settings, and records uploads.
	Jobs *SBOMJobs

	// Elected is closed when the replica becomes the leader.
	Elected <-chan struct{}

	// sbomTimeout and lookupTimeout are the time limits of the two
	// routes, which are uploadSBOMTimeout and uploadLookupTimeout when
	// they are not set. refusalTimeout is the time limit of a request
	// until it is let through, which is uploadRefusalTimeout when it is
	// not set.
	sbomTimeout    time.Duration
	lookupTimeout  time.Duration
	refusalTimeout time.Duration

	// active is the number of admitted requests, guarded by Jobs.mu with MaxJobs.
	active int
}

// NeedLeaderElection says that the server runs on every replica.
func (s *UploadServer) NeedLeaderElection() bool {
	return false
}

// Start serves the endpoint until the context is done.
func (s *UploadServer) Start(ctx context.Context) error {
	log := ctrl.LoggerFrom(ctx).WithName("upload")

	listener := s.Listener
	if listener == nil {
		var err error
		listener, err = (&net.ListenConfig{}).Listen(ctx, "tcp", s.Addr)
		if err != nil {
			return fmt.Errorf("failed to listen on %s: %w", s.Addr, err)
		}
	}

	server := &http.Server{
		Handler:           s.Handler(),
		ReadHeaderTimeout: uploadHeaderTimeout,
		MaxHeaderBytes:    uploadMaxHeaderBytes,
		IdleTimeout:       uploadIdleTimeout,
		BaseContext:       func(net.Listener) context.Context { return ctrl.LoggerInto(context.Background(), log) },
	}

	stopped := make(chan struct{})
	go func() {
		defer close(stopped)
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), uploadShutdownTimeout)
		defer cancel()
		if err := server.Shutdown(shutdownCtx); err != nil {
			_ = server.Close()
		}
	}()

	log.Info("Starting the upload endpoint", "addr", listener.Addr().String())
	var err error
	if s.CertWatcher != nil {
		server.TLSConfig = &tls.Config{GetCertificate: s.CertWatcher.GetCertificate}
		err = server.ServeTLS(listener, "", "")
	} else {
		err = server.Serve(listener)
	}
	if err != nil && !errors.Is(err, http.ErrServerClosed) {
		return fmt.Errorf("the upload endpoint failed: %w", err)
	}
	<-stopped
	return nil
}

// Handler serves the two Job routes with a shared request limit and deadlines.
func (s *UploadServer) Handler() http.Handler {
	proxy := &httputil.ReverseProxy{
		Rewrite: func(r *httputil.ProxyRequest) {
			r.SetURL(s.ScannerURL)
			// Go consumes Expect on HTTP/2. Let the scanner refuse an upload
			// before the proxy starts reading its body from the Job.
			if r.In.ProtoMajor == 2 && r.In.Method == http.MethodPut {
				r.Out.Header.Set("Expect", "100-continue")
			}
		},
		Transport: scannerTransport(),
		// An SBOM is passed on as it comes, and so is its answer.
		FlushInterval: -1,
		// The scanner acknowledges an upload with 201 and with no other
		// status, once the SBOM is on its volume.
		ModifyResponse: func(resp *http.Response) error {
			if job, ok := resp.Request.Context().Value(uploadJobKey{}).(types.UID); ok && resp.StatusCode == http.StatusCreated {
				s.Jobs.Uploaded(job)
			}
			return nil
		},
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			ctrl.LoggerFrom(r.Context()).Error(err, "Failed to pass a request to the scanner",
				"path", r.URL.Path, "remote", r.RemoteAddr)
			writeUploadError(w, http.StatusBadGateway, ReasonScannerUnavailable,
				"the request could not be passed to the scanner")
		},
	}

	mux := http.NewServeMux()
	mux.Handle("PUT /v1/sboms/{digest}/{os}/{arch}", s.guard(proxy, cmp.Or(s.sbomTimeout, uploadSBOMTimeout)))
	mux.Handle("POST /v1/java/lookups", s.guard(proxy, cmp.Or(s.lookupTimeout, uploadLookupTimeout)))

	// Even an unmatched route needs a deadline: HTTP/1 may drain a refused
	// body on the connection. HTTP/2 applies the deadlines to the stream.
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		setDeadline(w, time.Now().Add(cmp.Or(s.refusalTimeout, uploadRefusalTimeout)))
		mux.ServeHTTP(w, r)
	})
}

// setDeadline limits reads and writes on the HTTP/1 connection or HTTP/2 stream.
func setDeadline(w http.ResponseWriter, deadline time.Time) {
	rc := http.NewResponseController(w)
	_ = rc.SetReadDeadline(deadline)
	_ = rc.SetWriteDeadline(deadline)
}

// scannerTransport connects directly to the scanner and supports Expect: 100-continue.
func scannerTransport() *http.Transport {
	return &http.Transport{
		DialContext:           (&net.Dialer{Timeout: uploadDialTimeout}).DialContext,
		IdleConnTimeout:       uploadIdleTimeout,
		ExpectContinueTimeout: uploadContinueTimeout,
	}
}

// guard admits requests for active Jobs up to the leader's request limit.
// With TLS the requesting pod must belong to the Job. Each admitted request gets its route deadline.
func (s *UploadServer) guard(next http.Handler, timeout time.Duration) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		log := ctrl.LoggerFrom(r.Context()).WithValues("path", r.URL.Path, "remote", r.RemoteAddr)
		refuse := func(status int, reason, message string) {
			log.Info("Refused a request", "status", status, "reason", reason, "message", message)
			writeUploadError(w, status, reason, message)
		}
		select {
		case <-s.Elected:
		default:
			refuse(http.StatusServiceUnavailable, ReasonNotLeader,
				"this replica of the controller is not the leader")
			return
		}

		s.Jobs.mu.Lock()
		if s.active >= max(s.Jobs.options.MaxJobs, len(s.Jobs.jobs))*uploadRequestsPerJob {
			s.Jobs.mu.Unlock()
			w.Header().Set("Retry-After", uploadRetryAfter)
			refuse(http.StatusTooManyRequests, ReasonTooManyRequests,
				"the upload endpoint serves as many requests as it takes")
			return
		}
		s.active++
		s.Jobs.mu.Unlock()
		defer func() {
			s.Jobs.mu.Lock()
			s.active--
			s.Jobs.mu.Unlock()
		}()

		readCtx, cancelRead := context.WithTimeout(r.Context(), cmp.Or(s.refusalTimeout, uploadRefusalTimeout))
		defer cancelRead()
		var owner *metav1.OwnerReference
		if s.CertWatcher != nil {
			var err error
			owner, err = s.uploadJobOwner(readCtx, r.Header.Get("Authorization"))
			r.Header.Del("Authorization")
			if err != nil {
				log = log.WithValues("error", err.Error())
				if errors.Is(err, errUploadToken) {
					refuse(http.StatusUnauthorized, ReasonUnauthorized, errUploadToken.Error())
					return
				}
				w.Header().Set("Retry-After", uploadRetryAfter)
				refuse(http.StatusServiceUnavailable, scanner.ReasonInternal, "the controller could not check the upload token or its pod")
				return
			}
			if owner == nil {
				refuse(http.StatusForbidden, ReasonForbidden, "the token does not identify a Job pod")
				return
			}
		}
		var key *scanner.ImageKey
		if r.Method == http.MethodPut {
			key = &scanner.ImageKey{
				Digest: r.PathValue("digest"),
				OS:     r.PathValue("os"), Arch: r.PathValue("arch"),
			}
			if err := key.Validate(); err != nil {
				refuse(http.StatusBadRequest, scanner.ReasonInvalidRequest, err.Error())
				return
			}
		}
		job, err := s.jobForRequest(readCtx, key, owner)
		cancelRead()
		if err != nil {
			log = log.WithValues("error", err.Error())
			w.Header().Set("Retry-After", uploadRetryAfter)
			refuse(http.StatusServiceUnavailable, scanner.ReasonInternal, "the controller could not read its SBOM jobs")
			return
		}
		if job == "" {
			refuse(http.StatusForbidden, ReasonForbidden,
				"no active SBOM job needs this request")
			return
		}

		// The request is let through: it gets the time of its route, for
		// its body, the work of the scanner and the answer.
		deadline := time.Now().Add(timeout)
		setDeadline(w, deadline)
		ctx, cancel := context.WithDeadline(r.Context(), deadline)
		defer cancel()
		if key != nil {
			ctx = context.WithValue(ctx, uploadJobKey{}, job)
		}
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

var errUploadToken = errors.New("a valid pod-bound upload token is required")

// +kubebuilder:rbac:groups=authentication.k8s.io,resources=tokenreviews,verbs=create

// uploadJobOwner reviews the token and reads its pod's controlling Job from the cache.
// A missing pod is a read error; a different UID or no controlling Job yields a nil owner.
func (s *UploadServer) uploadJobOwner(ctx context.Context, authorization string) (*metav1.OwnerReference, error) {
	scheme, token, _ := strings.Cut(authorization, " ")
	token = strings.TrimSpace(token)
	if !strings.EqualFold(scheme, "Bearer") || token == "" {
		return nil, errUploadToken
	}
	review := &authv1.TokenReview{Spec: authv1.TokenReviewSpec{Token: token, Audiences: []string{uploadAudience}}}
	if err := s.Jobs.Create(ctx, review); err != nil {
		return nil, err
	}
	status := review.Status
	namespace := s.Jobs.options.Namespace
	if !status.Authenticated {
		if status.Error != "" {
			return nil, fmt.Errorf("%w: %s", errUploadToken, status.Error)
		}
		return nil, errUploadToken
	}
	if !slices.Contains(status.Audiences, uploadAudience) ||
		status.User.Username != "system:serviceaccount:"+namespace+":"+SBOMJobName {
		return nil, errUploadToken
	}
	names := status.User.Extra["authentication.kubernetes.io/pod-name"]
	uids := status.User.Extra["authentication.kubernetes.io/pod-uid"]
	if len(names) != 1 || names[0] == "" || len(uids) != 1 || uids[0] == "" {
		return nil, errUploadToken
	}
	var pod corev1.Pod
	if err := s.Jobs.Get(ctx, client.ObjectKey{Namespace: namespace, Name: names[0]}, &pod); err != nil {
		return nil, err
	}
	owner := metav1.GetControllerOf(&pod)
	if string(pod.UID) != uids[0] || owner == nil || owner.Kind != "Job" || owner.APIVersion != batchv1.SchemeGroupVersion.String() {
		return nil, nil
	}
	return owner, nil
}

// jobForRequest finds the active Job for an image or pod. An unauthenticated
// lookup needs any active SBOM Job. An empty UID means no Job matched.
func (s *UploadServer) jobForRequest(ctx context.Context, key *scanner.ImageKey, owner *metav1.OwnerReference) (types.UID, error) {
	namespace := s.Jobs.options.Namespace
	if key != nil || owner != nil {
		var name string
		if key != nil {
			name = sbomJobName(*key)
		} else {
			name = owner.Name
		}
		job, err := readSBOMJob(ctx, s.Jobs.Client, namespace, name, key)
		if job == nil {
			return "", err
		}
		if owner != nil && (owner.Name != job.Name || owner.UID != job.UID) {
			return "", nil
		}
		if finished, _ := sbomJobFinished(job); finished {
			return "", nil
		}
		return job.UID, nil
	}

	var list batchv1.JobList
	if err := s.Jobs.List(ctx, &list, client.InNamespace(namespace),
		client.MatchingLabelsSelector{Selector: SBOMJobSelector()}); err != nil {
		return "", err
	}
	for i := range list.Items {
		job := &list.Items[i]
		if finished, _ := sbomJobFinished(job); finished || !job.DeletionTimestamp.IsZero() {
			continue
		}
		if image, err := sbomJobImageKey(job); err == nil && job.Name == sbomJobName(image) {
			return job.UID, nil
		}
	}
	return "", nil
}

// uploadJobKey is the key under which the context of a request that is
// let through holds the UID of the Job waiting for its SBOM.
type uploadJobKey struct{}

// writeUploadError writes an answer of the endpoint itself,
// in the form of the errors of the API of the scanner.
func writeUploadError(w http.ResponseWriter, status int, reason, message string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(scanner.APIError{Reason: reason, Message: message})
}
