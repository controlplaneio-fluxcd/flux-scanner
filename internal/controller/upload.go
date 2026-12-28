// Copyright 2026 Stefan Prodan.
// SPDX-License-Identifier: AGPL-3.0

package controller

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"time"

	batchv1 "k8s.io/api/batch/v1"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/controlplaneio-fluxcd/flux-scanner/internal/scanner"
)

// On its two routes the endpoint can answer 400 InvalidRequest (invalid
// digest or platform), 403 Forbidden, 429 TooManyRequests, 502
// ScannerUnavailable, or 503 NotLeader or Internal (cache read failed).
// A response received from the scanner is passed through unchanged.
const (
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
	// uploadRequestsPerJob scales the global limit with the number of Jobs
	// that can run. A retry can arrive before the previous request ends.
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

// UploadServer is the endpoint of the controller that the SBOM Jobs call.
// It has the two routes of the API of the scanner that a Job needs, with
// the same paths, and passes them on to the scanner, which listens on the
// loopback address of the pod:
//
//	PUT  /v1/sboms/{digest}/{os}/{arch}   the SBOM of an image
//	POST /v1/java/lookups                 questions about Java archives
//
// A request is streamed to the scanner and its answer is streamed back:
// the status, the header and the body are the scanner's, and no copy of
// an SBOM is kept. The size limits are the scanner's too.
//
// The endpoint does not authenticate requests. It accepts an SBOM only for
// the digest and platform of an active Job. Java lookups name no image and
// are accepted while any Job is active. The global request limit is twice
// the maximum number of Jobs.
//
// Every request has a time limit, whatever its path and its method: a
// short one until it is let through to the scanner, and then the one of
// its route. A client that stops sending is cut off at the limit.
//
// The server runs on every replica, so that the port answers, and only
// the leader passes requests on: the scanner of another replica is not
// the one that the Jobs were started for. A nonleader answers 503, which
// the sbom command tries again.
type UploadServer struct {
	// Addr is the address the server listens on, such as :9292.
	Addr string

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

	// slots holds a value for every request that is being served.
	slots chan struct{}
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
	if err := server.Serve(listener); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return fmt.Errorf("the upload endpoint failed: %w", err)
	}
	<-stopped
	return nil
}

// Handler serves the two Job routes with a shared request limit and deadlines.
func (s *UploadServer) Handler() http.Handler {
	s.slots = make(chan struct{}, max(1, s.Jobs.Options.MaxJobs)*uploadRequestsPerJob)

	proxy := &httputil.ReverseProxy{
		Rewrite: func(r *httputil.ProxyRequest) {
			r.SetURL(s.ScannerURL)
		},
		Transport: scannerTransport(cap(s.slots)),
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

	// Every request gets a deadline before anything else is done with it,
	// also one for a path or a method that the endpoint does not have:
	// the server reads what is left of the body of a request after it is
	// answered, and would wait for it without an end. A deadline stays on
	// a connection until the next one is set, and a connection serves
	// several requests, so it is set for each of them.
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		setDeadline(w, time.Now().Add(cmp.Or(s.refusalTimeout, uploadRefusalTimeout)))
		mux.ServeHTTP(w, r)
	})
}

// setDeadline sets the time at which the read of a request
// and the write of its answer are cut off.
func setDeadline(w http.ResponseWriter, deadline time.Time) {
	rc := http.NewResponseController(w)
	_ = rc.SetReadDeadline(deadline)
	_ = rc.SetWriteDeadline(deadline)
}

// scannerTransport returns the transport of the requests that are passed
// on to the scanner, which keeps at most the given number of connections.
// It uses no proxy of the environment, as the scanner is in the pod.
//
// A Job announces an upload with "Expect: 100-continue". The header is
// passed on, and the body is asked of the Job only when the scanner asks
// for it: an SBOM that the scanner refuses by its size, its engine or its
// revision is never sent, neither to the controller nor to the scanner.
func scannerTransport(conns int) *http.Transport {
	return &http.Transport{
		DialContext:           (&net.Dialer{Timeout: uploadDialTimeout}).DialContext,
		MaxIdleConns:          conns,
		MaxIdleConnsPerHost:   conns,
		IdleConnTimeout:       uploadIdleTimeout,
		ExpectContinueTimeout: uploadContinueTimeout,
	}
}

// guard admits requests on the leader up to the global limit. An upload
// needs a cached active Job for its image; a lookup needs any such Job.
// An admitted request gets the deadline of its route.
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

		select {
		case s.slots <- struct{}{}:
			defer func() { <-s.slots }()
		default:
			w.Header().Set("Retry-After", uploadRetryAfter)
			refuse(http.StatusTooManyRequests, ReasonTooManyRequests,
				"the upload endpoint serves as many requests as it takes")
			return
		}

		var key *scanner.ImageKey
		if r.Method == http.MethodPut {
			key = &scanner.ImageKey{
				Digest:   r.PathValue("digest"),
				Platform: scanner.Platform{OS: r.PathValue("os"), Arch: r.PathValue("arch")},
			}
			if err := key.Validate(); err != nil {
				refuse(http.StatusBadRequest, scanner.ReasonInvalidRequest, err.Error())
				return
			}
		}
		readCtx, cancelRead := context.WithTimeout(r.Context(), cmp.Or(s.refusalTimeout, uploadRefusalTimeout))
		job, err := s.jobForRequest(readCtx, key)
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

// jobForRequest reads the cached Job by image key, or looks for any active
// SBOM Job for a Java lookup. An empty UID means there is no matching Job.
func (s *UploadServer) jobForRequest(ctx context.Context, key *scanner.ImageKey) (types.UID, error) {
	namespace := s.Jobs.Options.Namespace
	if key != nil {
		job, err := readSBOMJob(ctx, s.Jobs.Client, namespace, *key)
		if job == nil {
			return "", err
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
