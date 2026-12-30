// Copyright 2026 Stefan Prodan.
// SPDX-License-Identifier: AGPL-3.0

// Package client is the client of the API of the scanner, which the
// server package documents. The controller calls the scanner with it on
// the loopback address of their pod, and the sbom command of a Job calls
// the controller with it, which passes the two routes of a Job on.
package client

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/controlplaneio-fluxcd/flux-scanner/internal/scanner"
)

// maxErrorBody is the number of bytes read of an answer that is an error.
const maxErrorBody = 64 << 10

// Error is an answer of the API that is not a success.
type Error struct {
	// StatusCode is the HTTP status of the answer.
	StatusCode int

	// Reason is one of the reasons of the scanner package. It is empty
	// when the answer did not come from the scanner, such as an error of
	// a proxy.
	Reason string

	// Message says what happened, for a person.
	Message string

	// SBOMRoot says whether a root Job made the stored SBOM, when known for ScanFailed.
	SBOMRoot *bool

	// RetryAfter is the wait in Retry-After, zero when absent or invalid.
	RetryAfter time.Duration
}

// Error returns the status, the reason and the message of the answer.
func (e *Error) Error() string {
	text := "scanner answered " + strconv.Itoa(e.StatusCode)
	if e.Reason != "" {
		text += " " + e.Reason
	}
	if e.Message != "" {
		text += ": " + e.Message
	}
	return text
}

// Reason returns the reason of an error that is an answer of the API,
// one of the reasons of the scanner package. It returns an empty text for
// any other error, such as a connection that was refused.
func Reason(err error) string {
	if apiErr, ok := errors.AsType[*Error](err); ok {
		return apiErr.Reason
	}
	return ""
}

// Client calls the API of a scanner.
// Its methods can be called from several goroutines.
type Client struct {
	// base is the URL the paths of the API are added to.
	base *url.URL

	http *http.Client
}

// New returns a client of the API at baseURL, such as
// http://127.0.0.1:9090. A nil httpClient means http.DefaultClient. The
// client sets no timeout: every call takes a context. An upload that the
// scanner refuses is not sent when the transport of httpClient has an
// ExpectContinueTimeout, as http.DefaultTransport has.
//
// The client follows no redirect, whatever httpClient says: the API has
// none, and an upload that is redirected is sent again as a GET, whose
// answer says nothing about the upload. A redirect is an Error.
func New(baseURL string, httpClient *http.Client) (*Client, error) {
	base, err := url.Parse(baseURL)
	if err != nil {
		return nil, fmt.Errorf("scanner URL %q is not valid: %w", baseURL, err)
	}
	if (base.Scheme != "http" && base.Scheme != "https") || base.Host == "" {
		return nil, fmt.Errorf("scanner URL %q is not an http or https URL", baseURL)
	}
	if httpClient == nil {
		httpClient = http.DefaultClient
	}
	// A copy: the client of the caller keeps its own redirects.
	own := *httpClient
	own.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &Client{base: base, http: &own}, nil
}

// Upload says what an SBOM that is sent to the scanner is.
type Upload struct {
	// Image is the image and the platform the SBOM is of.
	Image scanner.ImageKey

	// Engine is the name of the engine that made the SBOM.
	Engine string

	// Revision is the SBOM revision of that engine.
	Revision int

	// Root says the Job made the SBOM as root.
	Root bool

	// Size is the size of the body in bytes, when it is known. The
	// scanner then refuses an SBOM over its limit before any of it is
	// sent. Zero means not known.
	Size int64
}

// PutSBOM sends an SBOM compressed with zstd to the scanner, which stores
// it and has it scanned. The body is streamed and never held in memory.
// When PutSBOM returns nil the scanner answered 201 and the SBOM is
// durable on the volume: no other answer counts, not even another
// success. The scan follows: Findings answers with the reason ScanPending
// until it is done.
func (c *Client) PutSBOM(ctx context.Context, upload Upload, body io.Reader) error {
	if err := upload.Image.Validate(); err != nil {
		return err
	}
	query := url.Values{
		"engine":   []string{upload.Engine},
		"revision": []string{strconv.Itoa(upload.Revision)},
	}
	if upload.Root {
		query.Set("root", "true")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPut,
		c.url("sboms", upload.Image)+"?"+query.Encode(), io.NopCloser(body))
	if err != nil {
		return err
	}
	if upload.Size > 0 {
		req.ContentLength = upload.Size
	}
	req.Header.Set("Content-Type", "application/zstd")
	// The scanner checks the request before it reads the body, and the
	// body is sent only once it says so or stays silent for a second.
	req.Header.Set("Expect", "100-continue")
	return c.do(req, http.StatusCreated, nil)
}

// Findings returns an image's findings and what made them, or an error such as
// SBOMNotFound, ScanPending or ScanFailed. A ScanFailed Error carries the
// retry delay and the stored SBOM's root mark when supplied.
func (c *Client) Findings(ctx context.Context, image scanner.ImageKey) (*scanner.ScanResult, error) {
	if err := image.Validate(); err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.url("findings", image), nil)
	if err != nil {
		return nil, err
	}
	var result scanner.ScanResult
	if err := c.do(req, http.StatusOK, &result); err != nil {
		return nil, err
	}
	return &result, nil
}

// SetImagesInUse sends the full list of the images that pods run. The
// scanner keeps the SBOMs of the list and removes the ones that no list
// has named for the retention period. It returns the number it removed.
func (c *Client) SetImagesInUse(ctx context.Context, images []scanner.ImageKey) (int, error) {
	if images == nil {
		images = []scanner.ImageKey{}
	}
	body, err := json.Marshal(scanner.ImagesInUse{Images: images})
	if err != nil {
		return 0, err
	}
	var retention scanner.Retention
	if err := c.doJSON(ctx, http.MethodPut, "/v1/images", body, &retention); err != nil {
		return 0, err
	}
	return retention.Removed, nil
}

// PutConfig applies the resolved settings. InvalidConfig means they were refused.
func (c *Client) PutConfig(ctx context.Context, config scanner.Config) error {
	body, err := json.Marshal(config)
	if err != nil {
		return err
	}
	return c.doJSON(ctx, http.MethodPut, "/v1/config", body, nil)
}

// Status returns the engine, the applied configuration digest, the state
// of the databases and the usage of the volume.
func (c *Client) Status(ctx context.Context) (*scanner.Status, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.base.JoinPath("/v1/status").String(), nil)
	if err != nil {
		return nil, err
	}
	var status scanner.Status
	if err := c.do(req, http.StatusOK, &status); err != nil {
		return nil, err
	}
	return &status, nil
}

// LookupJava asks the scanner questions about Java archives and returns
// one answer per query, in the order of the queries. A list that is over
// the limits of one batch, scanner.MaxJavaQueries queries and
// scanner.MaxJavaLookupSize bytes, is sent as several batches, one after
// the other. The error has the reason NotSupported when the engine has no
// index of Java archives.
func (c *Client) LookupJava(ctx context.Context, queries []scanner.JavaQuery) ([]scanner.JavaAnswer, error) {
	if len(queries) == 0 {
		return c.lookupJava(ctx, []scanner.JavaQuery{})
	}
	answers := make([]scanner.JavaAnswer, 0, len(queries))
	for batch := range slices.Chunk(queries, scanner.MaxJavaQueries) {
		got, err := c.lookupJava(ctx, batch)
		if err != nil {
			return nil, err
		}
		answers = append(answers, got...)
	}
	return answers, nil
}

// lookupJava sends one batch of at most scanner.MaxJavaQueries queries,
// or its two halves when its body would be over the limit.
func (c *Client) lookupJava(ctx context.Context, queries []scanner.JavaQuery) ([]scanner.JavaAnswer, error) {
	body, err := json.Marshal(scanner.JavaLookup{Queries: queries})
	if err != nil {
		return nil, err
	}
	if len(body) > scanner.MaxJavaLookupSize && len(queries) > 1 {
		half := len(queries) / 2
		first, err := c.lookupJava(ctx, queries[:half])
		if err != nil {
			return nil, err
		}
		second, err := c.lookupJava(ctx, queries[half:])
		if err != nil {
			return nil, err
		}
		return append(first, second...), nil
	}

	var answers scanner.JavaAnswers
	if err := c.doJSON(ctx, http.MethodPost, "/v1/java/lookups", body, &answers); err != nil {
		return nil, err
	}
	if len(answers.Answers) != len(queries) {
		return nil, fmt.Errorf("scanner gave %d answers to %d queries", len(answers.Answers), len(queries))
	}
	return answers.Answers, nil
}

// url returns the URL of an image under a collection of the API.
func (c *Client) url(collection string, image scanner.ImageKey) string {
	return c.base.JoinPath("v1", collection, image.Digest, image.OS, image.Arch).String()
}

// doJSON sends a request with a JSON body and reads the answer into out.
func (c *Client) doJSON(ctx context.Context, method, path string, body []byte, out any) error {
	req, err := http.NewRequestWithContext(ctx, method, c.base.JoinPath(path).String(), bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	return c.do(req, http.StatusOK, out)
}

// do sends a request and reads the answer into out, when out is not nil.
// An answer with another status than the one the route answers a success
// with is returned as an Error: a redirect, and a success of another
// server on the way.
func (c *Client) do(req *http.Request, status int, out any) error {
	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	if resp.StatusCode != status {
		return readError(resp)
	}
	if out == nil {
		return nil
	}
	if err := json.NewDecoder(resp.Body).Decode(out); err != nil {
		return fmt.Errorf("failed to read the answer of the scanner: %w", err)
	}
	return nil
}

// readError turns an unsuccessful answer and its Retry-After seconds into an Error.
func readError(resp *http.Response) error {
	apiErr := &Error{StatusCode: resp.StatusCode}
	if seconds, err := strconv.ParseUint(resp.Header.Get("Retry-After"), 10, 32); err == nil {
		apiErr.RetryAfter = time.Duration(seconds) * time.Second
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, maxErrorBody))

	var parsed scanner.APIError
	if err := json.Unmarshal(body, &parsed); err == nil && parsed.Reason != "" {
		apiErr.Reason, apiErr.Message = parsed.Reason, parsed.Message
		apiErr.SBOMRoot = parsed.SBOMRoot
		return apiErr
	}
	// Not an answer of the scanner: a proxy on the way, or another server.
	apiErr.Message = strings.TrimSpace(string(body))
	if apiErr.Message == "" {
		apiErr.Message = http.StatusText(resp.StatusCode)
	}
	return apiErr
}
