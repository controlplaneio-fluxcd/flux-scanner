// Copyright 2026 Stefan Prodan.
// SPDX-License-Identifier: AGPL-3.0

package server

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"slices"
	"strconv"
	"syscall"
	"time"

	"github.com/controlplaneio-fluxcd/flux-scanner/internal/scanner"
	"github.com/controlplaneio-fluxcd/flux-scanner/internal/scanner/store"
)

// routes registers the routes of the API.
func (s *Server) routes() {
	s.mux.HandleFunc("PUT /v1/config", s.putConfig)
	s.mux.HandleFunc("PUT /v1/sboms/{digest}/{os}/{arch}", s.whenConfigured(s.putSBOM))
	s.mux.HandleFunc("GET /v1/findings/{digest}/{os}/{arch}", s.whenConfigured(s.getFindings))
	s.mux.HandleFunc("PUT /v1/images", s.whenConfigured(s.putImages))
	s.mux.HandleFunc("GET /v1/status", s.getStatus)
	s.mux.HandleFunc("POST /v1/java/lookups", s.whenConfigured(s.postJavaLookups))
}

// whenConfigured keeps requests off the volume until the controller sends settings.
func (s *Server) whenConfigured(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-s.configured:
			next(w, r)
		default:
			s.writeError(w, http.StatusServiceUnavailable, scanner.ReasonDatabaseNotReady, "the scanner is not configured")
		}
	}
}

// timed gives every request the time it can take: the time to send it,
// the same for an upload and for any other request, and that time again
// to read its answer, counted from when the answer starts. A client that
// stalls loses its connection, and with it the temp file or the database
// build that its request holds.
func (s *Server) timed(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// A deadline stays on its connection, so the one of the answer
		// before this request is replaced here, and writeJSON brings it
		// forward. A connection that takes no deadline is one of a test
		// that calls the handler without a server.
		controller := http.NewResponseController(w)
		now := time.Now()
		_ = controller.SetReadDeadline(now.Add(s.requestTimeout))
		_ = controller.SetWriteDeadline(now.Add(2 * s.requestTimeout))
		next.ServeHTTP(w, r)
	})
}

// writeJSON answers with a JSON body, which the client has the time of
// a request to read, however long the request took to arrive.
func (s *Server) writeJSON(w http.ResponseWriter, status int, body any) {
	_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(s.requestTimeout))
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(body); err != nil {
		s.log.Debug("failed to write an answer", "error", err)
	}
}

// writeError answers with an error of the API.
func (s *Server) writeError(w http.ResponseWriter, status int, reason, message string) {
	s.writeJSON(w, status, scanner.APIError{Reason: reason, Message: message})
}

// writeStorageError answers for a write to the volume that failed: the
// volume is full, or the scanner is at fault.
func (s *Server) writeStorageError(w http.ResponseWriter, err error) {
	if errors.Is(err, syscall.ENOSPC) || errors.Is(err, syscall.EDQUOT) {
		s.writeError(w, http.StatusInsufficientStorage, scanner.ReasonVolumeFull, "the volume is full")
		return
	}
	s.log.Error("failed to write to the volume", "error", err)
	s.writeError(w, http.StatusInternalServerError, scanner.ReasonInternal, err.Error())
}

// keyFromPath reads the image and the platform from the path of a
// request and checks them.
func keyFromPath(r *http.Request) (scanner.ImageKey, error) {
	key := scanner.ImageKey{
		Digest:   r.PathValue("digest"),
		Platform: scanner.Platform{OS: r.PathValue("os"), Arch: r.PathValue("arch")},
	}
	return key, key.Validate()
}

// volumeFull says whether the volume has no room for one more upload of
// the largest size.
func (s *Server) volumeFull() (bool, store.Usage, error) {
	usage, err := s.opts.VolumeUsage()
	if err != nil {
		return false, usage, err
	}
	return usage.Available < s.opts.MaxUploadSize, usage, nil
}

// errSBOMTooLarge is the error of an upload that decompresses to more
// than the limit.
var errSBOMTooLarge = errors.New("the SBOM is over the limit")

// upload copies what is read of the body of an upload to a file, and
// keeps the two kinds of failure apart: the client's and the volume's.
type upload struct {
	body io.Reader
	file io.Writer

	readErr  error
	writeErr error
}

// Read reads from the body and writes what it read to the file. What
// could not be written is not handed on: the reader of an upload must
// not take for whole what the file has only a part of.
func (u *upload) Read(p []byte) (int, error) {
	if u.writeErr != nil {
		return 0, u.writeErr
	}
	n, err := u.body.Read(p)
	if n > 0 {
		if _, writeErr := u.file.Write(p[:n]); writeErr != nil {
			u.writeErr = writeErr
			return 0, writeErr
		}
	}
	if err != nil && err != io.EOF {
		u.readErr = err
	}
	return n, err
}

// receive writes the body of an upload to a file while it decompresses it
// to count what it holds. Both limits cut the upload off while it is read:
// the body's by the reader it is given, and the content's here.
func (s *Server) receive(u *upload) error {
	dec, err := store.Decompress(u)
	if err != nil {
		return err
	}
	defer dec.Close()

	size, err := io.Copy(io.Discard, io.LimitReader(dec, s.opts.MaxSBOMSize+1))
	switch {
	case size > s.opts.MaxSBOMSize:
		return errSBOMTooLarge
	case err != nil:
		return err
	case size == 0:
		return errors.New("the SBOM is empty")
	}
	return nil
}

// putSBOM stores the SBOM of an image and has it scanned.
func (s *Server) putSBOM(w http.ResponseWriter, r *http.Request) {
	key, err := keyFromPath(r)
	if err != nil {
		s.writeError(w, http.StatusBadRequest, scanner.ReasonInvalidRequest, err.Error())
		return
	}
	query := r.URL.Query()
	engine, revision := query.Get("engine"), query.Get("revision")
	root := query.Get("root")
	if query.Has("root") && root != "true" && root != "false" {
		s.writeError(w, http.StatusBadRequest, scanner.ReasonInvalidRequest, "root must be true or false")
		return
	}
	if engine == "" || revision == "" {
		s.writeError(w, http.StatusBadRequest, scanner.ReasonInvalidRequest,
			"the upload does not name its engine and its SBOM revision")
		return
	}
	if engine != s.info.Name || revision != strconv.Itoa(s.info.SBOMRevision) {
		s.writeError(w, http.StatusConflict, scanner.ReasonEngineMismatch, fmt.Sprintf(
			"the SBOM is of engine %s at revision %s, the scanner takes engine %s at revision %d",
			strconv.Quote(engine), strconv.Quote(revision), s.info.Name, s.info.SBOMRevision))
		return
	}
	tooLarge := fmt.Sprintf("the upload is over the limit of %d bytes", s.opts.MaxUploadSize)
	if r.ContentLength > s.opts.MaxUploadSize {
		s.writeError(w, http.StatusRequestEntityTooLarge, scanner.ReasonTooLarge, tooLarge)
		return
	}
	full, _, err := s.volumeFull()
	if err != nil {
		s.writeStorageError(w, err)
		return
	}
	if full {
		s.writeError(w, http.StatusInsufficientStorage, scanner.ReasonVolumeFull, "the volume is full")
		return
	}

	file, err := s.store.CreateSBOMTemp(root == "true")
	if err != nil {
		s.writeStorageError(w, err)
		return
	}
	u := &upload{body: http.MaxBytesReader(w, r.Body, s.opts.MaxUploadSize), file: s.uploadFile(file)}
	// A write that failed counts, whatever the decoder made of the
	// bytes it had by then.
	if err := errors.Join(s.receive(u), u.writeErr); err != nil {
		_ = file.Discard()
		var maxBytes *http.MaxBytesError
		switch {
		case errors.Is(err, errSBOMTooLarge):
			// The client learns why only if it can send the rest first,
			// and the rest is under the limit of an upload.
			_, _ = io.Copy(io.Discard, u.body)
			s.writeError(w, http.StatusRequestEntityTooLarge, scanner.ReasonTooLarge,
				fmt.Sprintf("the SBOM decompresses to more than the limit of %d bytes", s.opts.MaxSBOMSize))
		case u.writeErr != nil:
			s.writeStorageError(w, u.writeErr)
		case errors.As(u.readErr, &maxBytes):
			s.writeError(w, http.StatusRequestEntityTooLarge, scanner.ReasonTooLarge, tooLarge)
		case u.readErr != nil:
			s.writeError(w, http.StatusBadRequest, scanner.ReasonInvalidRequest,
				"the upload ended early: "+u.readErr.Error())
		default:
			s.writeError(w, http.StatusBadRequest, scanner.ReasonInvalidRequest,
				"the upload is not an SBOM compressed with zstd: "+err.Error())
		}
		return
	}
	if err := s.store.SaveSBOM(file, key, s.info.SBOMRevision); err != nil {
		s.writeStorageError(w, err)
		return
	}

	// The SBOM is durable: the upload is acknowledged, and the scan
	// follows. What the scan of the SBOM before it failed with is void.
	s.uploaded(key)
	s.enqueue(key)
	s.log.Info("SBOM stored", "image", key.String(), "revision", s.info.SBOMRevision)
	// The time the upload and the sync took is not taken from the time
	// the client has to read the answer.
	_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(s.requestTimeout))
	w.WriteHeader(http.StatusCreated)
}

// getFindings returns stored findings or says why there are none. A failed scan
// reports the stored SBOM's root mark and when the scanner will try again.
func (s *Server) getFindings(w http.ResponseWriter, r *http.Request) {
	key, err := keyFromPath(r)
	if err != nil {
		s.writeError(w, http.StatusBadRequest, scanner.ReasonInvalidRequest, err.Error())
		return
	}
	// The SBOM comes first: findings are served only next to the SBOM
	// they were made from.
	revisions, err := s.store.SBOMRevisions(key)
	if err != nil {
		s.log.Error("failed to list the SBOMs", "image", key.String(), "error", err)
		s.writeError(w, http.StatusInternalServerError, scanner.ReasonInternal, err.Error())
		return
	}
	if len(revisions) == 0 {
		s.writeError(w, http.StatusNotFound, scanner.ReasonSBOMNotFound, "the scanner has no SBOM of the image")
		return
	}
	result, err := s.store.ReadFindings(key)
	if err == nil && slices.Contains(revisions, result.SBOMRevision) {
		s.writeJSON(w, http.StatusOK, result)
		return
	}
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		s.log.Error("failed to read findings", "image", key.String(), "error", err)
		s.writeError(w, http.StatusInternalServerError, scanner.ReasonInternal, err.Error())
		return
	}
	revision, ok := scanRevision(revisions, s.info.SBOMRevision)
	if !ok {
		// What is stored was made by a newer engine, before a rollback.
		s.writeError(w, http.StatusNotFound, scanner.ReasonSBOMNotFound,
			"the scanner has no SBOM of the image that its engine can scan")
		return
	}
	if failure := s.failure(key); failure != nil {
		body := scanner.APIError{Reason: scanner.ReasonScanFailed, Message: failure.message}
		if root, err := s.store.SBOMRoot(key, revision); err != nil {
			s.log.Error("failed to read the SBOM root mark", "image", key.String(), "error", err)
		} else {
			body.SBOMRoot = &root
		}
		seconds := math.Ceil(failure.retryAt.Sub(s.opts.Now()).Seconds())
		w.Header().Set("Retry-After", strconv.Itoa(max(1, int(seconds))))
		s.writeJSON(w, http.StatusConflict, body)
		return
	}

	// The SBOM has no findings and no scan of it failed: its scan waits,
	// or its findings file is damaged. Either way a scan is due, and
	// one is started unless one runs.
	message := "the SBOM is stored and its scan has not finished"
	status := s.vulnDB.status(s.opts.Now(), s.currentSettings().maxAge)
	switch {
	case !status.Downloaded:
		message = "the SBOM is stored and is scanned once the vulnerability database is downloaded"
	case status.TooOld:
		message = "the SBOM is stored and is not scanned: " + errDatabaseTooOld.Error()
	default:
		s.enqueue(key)
	}
	s.writeError(w, http.StatusConflict, scanner.ReasonScanPending, message)
}

// putImages takes the list of the images in use and applies the
// retention: the SBOMs of the list are marked as in use now, and the
// ones that no list named for the retention period are removed.
func (s *Server) putImages(w http.ResponseWriter, r *http.Request) {
	var list scanner.ImagesInUse
	if !s.readJSON(w, r, maxImagesSize, &list) {
		return
	}
	if list.Images == nil {
		// A body without the list is not an empty list: taking it for
		// one would age every SBOM towards its removal.
		s.writeError(w, http.StatusBadRequest, scanner.ReasonInvalidRequest, "the body has no list of images")
		return
	}
	for i, key := range list.Images {
		if err := key.Validate(); err != nil {
			s.writeError(w, http.StatusBadRequest, scanner.ReasonInvalidRequest, fmt.Sprintf("image %d: %v", i, err))
			return
		}
	}

	now := s.opts.Now()
	if err := s.store.Touch(list.Images, now); err != nil {
		s.writeStorageError(w, err)
		return
	}
	removed, err := s.store.RemoveUnused(now.Add(-s.currentSettings().retention))
	if err != nil {
		s.writeStorageError(w, err)
		return
	}
	if removed > 0 {
		s.forgetRemoved()
		s.log.Info("unused SBOMs removed", "removed", removed)
	}
	s.writeJSON(w, http.StatusOK, scanner.Retention{Removed: removed})
}

// readJSON reads the body of a request into v. The body is one JSON
// value of at most limit bytes and nothing after it. readJSON answers the
// request and returns false when the body is anything else.
func (s *Server) readJSON(w http.ResponseWriter, r *http.Request, limit int64, v any) bool {
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, limit))
	decoder.DisallowUnknownFields()
	var maxBytes *http.MaxBytesError
	err := decoder.Decode(v)
	if err == nil {
		if _, err = decoder.Token(); err == io.EOF {
			return true
		}
		if !errors.As(err, &maxBytes) {
			err = errors.New("it holds more than one JSON value")
		}
	}
	if errors.As(err, &maxBytes) {
		s.writeError(w, http.StatusRequestEntityTooLarge, scanner.ReasonTooLarge,
			fmt.Sprintf("the body is over the limit of %d bytes", limit))
		return false
	}
	message := "the body cannot be read"
	if _, sensitive := v.(*scanner.Config); !sensitive {
		message += ": " + err.Error()
	}
	s.writeError(w, http.StatusBadRequest, scanner.ReasonInvalidRequest, message)
	return false
}

// getStatus returns the engine's current revisions and the state of the scanner.
func (s *Server) getStatus(w http.ResponseWriter, _ *http.Request) {
	config := s.currentSettings()
	status := scanner.Status{
		Engine:         s.info.Name,
		EngineVersion:  s.info.Version,
		SBOMRevision:   s.info.SBOMRevision,
		ScanRevision:   s.info.ScanRevision,
		KnownExploited: s.info.KnownExploited,
		Configured:     config.digest != "",
		ConfigDigest:   config.digest,
		Database:       s.vulnDB.status(s.opts.Now(), config.maxAge),
	}
	status.Ready = status.Configured && status.Database.Downloaded && !status.Database.TooOld
	if s.javaIndex != nil {
		index := s.javaIndex.status(s.opts.Now(), 0)
		status.JavaIndex = &index
		status.Ready = status.Ready && index.Downloaded
	}

	if !status.Configured {
		s.writeJSON(w, http.StatusOK, status)
		return
	}
	full, usage, err := s.volumeFull()
	if err != nil {
		s.writeStorageError(w, err)
		return
	}
	status.Volume = scanner.VolumeStatus{
		CapacityBytes:  usage.Capacity,
		AvailableBytes: usage.Available,
		Full:           full,
	}
	s.writeJSON(w, http.StatusOK, status)
}

// postJavaLookups answers a batch of questions about Java archives from
// the index of the engine.
func (s *Server) postJavaLookups(w http.ResponseWriter, r *http.Request) {
	indexer, ok := s.engine.(scanner.JavaIndexer)
	if !ok {
		s.writeError(w, http.StatusNotFound, scanner.ReasonNotSupported,
			fmt.Sprintf("engine %s has no index of Java archives", s.info.Name))
		return
	}
	var lookup scanner.JavaLookup
	if !s.readJSON(w, r, scanner.MaxJavaLookupSize, &lookup) {
		return
	}
	if len(lookup.Queries) > scanner.MaxJavaQueries {
		s.writeError(w, http.StatusRequestEntityTooLarge, scanner.ReasonTooLarge,
			fmt.Sprintf("the batch has %d queries, over the limit of %d", len(lookup.Queries), scanner.MaxJavaQueries))
		return
	}
	index, err := s.javaIndex.acquire()
	if err != nil {
		w.Header().Set("Retry-After", "30")
		s.writeError(w, http.StatusServiceUnavailable, scanner.ReasonDatabaseNotReady, err.Error())
		return
	}
	defer index.release()

	answers, err := indexer.LookupJava(r.Context(), index.dir, lookup.Queries)
	if err == nil && len(answers) != len(lookup.Queries) {
		err = fmt.Errorf("the engine gave %d answers to %d queries", len(answers), len(lookup.Queries))
	}
	if err != nil {
		s.log.Error("Java lookup failed", "error", err)
		s.writeError(w, http.StatusInternalServerError, scanner.ReasonInternal, err.Error())
		return
	}
	if answers == nil {
		answers = []scanner.JavaAnswer{}
	}
	s.writeJSON(w, http.StatusOK, scanner.JavaAnswers{Answers: answers})
}
