// Copyright 2026 Stefan Prodan.
// SPDX-License-Identifier: AGPL-3.0

package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	v6 "github.com/anchore/grype/grype/db/v6"
	"github.com/anchore/grype/grype/db/v6/distribution"
	"github.com/anchore/grype/grype/db/v6/installation"
	"github.com/mholt/archives"
	"gorm.io/gorm"

	"github.com/controlplaneio-fluxcd/flux-scanner/internal/scanner"
)

const (
	// DefaultDatabaseURL is the URL of the listing of Anchore, where the
	// grype program gets its database from.
	DefaultDatabaseURL = "https://grype.anchore.io/databases"

	// listingTimeout is the time the download of the listing can take.
	// The listing is one small file.
	listingTimeout = 30 * time.Second

	// responseTimeout is the time the server of the database has to
	// start an answer. The time an answer takes to arrive in full is
	// bounded by the context of the call.
	responseTimeout = time.Minute

	// buildNameLayout is the layout of the name of a build, which is the
	// time the build was made, in UTC: 20261227T013122Z.
	buildNameLayout = "20060102T150405Z"

	// checksumPrefix starts the checksum of an archive in the listing.
	checksumPrefix = "sha256:"

	// maxListingSize is the size limit of the listing, in bytes. The
	// listing of Anchore has under 300.
	maxListingSize = 1 << 20

	// maxArchiveSize is the size limit of the archive of a build, in
	// bytes: 4 GiB. The archive of Anchore has about 230 MB. The archive
	// is written to the volume before its checksum is known.
	maxArchiveSize = 4 << 30

	// maxUnpackedSize is the size limit of the files of an archive once
	// they are unpacked, in bytes: 32 GiB. The database of Anchore has
	// about 3 GB in its archive, and 4.2 GB with the indexes that the
	// import adds.
	maxUnpackedSize = 32 << 30

	// maxRedirects is the number of redirects that a download follows,
	// as the HTTP client of Go does when it is not told otherwise.
	maxRedirects = 10

	// readFailuresCallback is the name of the gorm callback that counts
	// the statements that fail.
	readFailuresCallback = "flux_scanner:read_failures"

	// epssProbe is a CVE that is in no database. The lookup of its EPSS
	// score has the reader read what it keeps about the scores.
	epssProbe = "CVE-0000-0000"
)

// schemaVersion is the version of the schema of a Grype database: the
// model, the revision and the addition, as in v6.1.4.
type schemaVersion [3]int

// minSchema is the oldest schema that this program scans with. A reader
// of Grype looks up nothing on the known-exploited list in a database
// older than v6.0.1 and no EPSS score in one older than v6.0.2, and says
// so with no error (Grype 0.124.0, newVulnerabilityDecoratorStore). The
// engine says that it has both.
var minSchema = schemaVersion{6, 0, 2}

// clientSchema is the schema of the Grype library that is linked in.
var clientSchema = schemaVersion{v6.ModelVersion, v6.Revision, v6.Addition}

// String returns the version as Grype writes it, such as v6.1.4.
func (v schemaVersion) String() string {
	return fmt.Sprintf("v%d.%d.%d", v[0], v[1], v[2])
}

// less says whether v is older than other.
func (v schemaVersion) less(other schemaVersion) bool {
	return slices.Compare(v[:], other[:]) < 0
}

// parseSchemaVersion reads a version as Grype writes it, with or without
// the leading v.
func parseSchemaVersion(s string) (schemaVersion, error) {
	var v schemaVersion
	if _, err := fmt.Sscanf(strings.TrimPrefix(s, "v"), "%d.%d.%d", &v[0], &v[1], &v[2]); err != nil || v.String() != "v"+strings.TrimPrefix(s, "v") {
		return schemaVersion{}, fmt.Errorf("%q is not a schema version", s)
	}
	return v, nil
}

// archiveRegexp matches the file name of an archive in the listing, which
// becomes the name of a file. Anchore's names have a time with colons.
var archiveRegexp = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:+-]{0,254}$`)

// Database downloads and verifies Grype database builds. Each build has
// its own directory so an update cannot replace a database in use.
type Database struct {
	// maxArchiveSize is the size limit of the archive, in bytes, and
	// maxUnpackedSize the one of its files when they are unpacked.
	maxArchiveSize  int64
	maxUnpackedSize int64

	// mu guards the fields below.
	mu sync.Mutex

	source *databaseSource

	// open holds the builds that are open, by their directory.
	open map[string]*openBuild
}

// databaseSource holds the immutable settings shared by the listing and
// archive requests of a download.
type databaseSource struct {
	listingURL *url.URL
	client     *http.Client
	userAgent  string
	tls        scanner.TLSConfig
	proxy      scanner.ProxyConfig
}

// openBuild is a database build that is open.
//
// A build has one reader, which all the scans of the build share. Any
// number of scans can use it at once, and they take turns: Grype opens
// the SQLite file with a shared cache, which lets one lookup of a process
// run at a time (Grype 0.124.0, measured: 3.4 scans a second with one
// scan at a time and with eight). Grype has no setting for it.
type openBuild struct {
	// reader is the open SQLite file.
	reader v6.Reader

	// providers hold the rules of the build. Each concurrent scan gets
	// its own provider to observe which OS queries found a release.
	providers sync.Pool

	// failures counts the statements on the file that failed.
	failures *readFailures
}

// readFailures counts the SQL statements on a database build that failed,
// and keeps the error of the last one. It is how a failure to read the
// database is told from every other error of a lookup: by where it comes
// from, not by what it looks like.
//
// Grype reads its database through gorm, one statement per read, and a
// statement that fails is seen here, whatever Grype then does with its
// error: return it, log it or drop it. A lookup can also fail before any
// statement, or after one that worked: on a CPE without a product, on
// criteria that contradict each other, on a record that has no data.
// Those errors are about a package or a record and count for nothing
// here.
//
// The one error of a statement that is not counted is a record that is
// not there, which gorm reports as an error and Grype reads as an answer.
// Any other is counted, also one that the caller got wrong, as nothing
// says that such a statement read what it was meant to.
//
// The statements do not say which scan they are for, so a scan fails when
// a statement on its build failed while it ran, its own or the one of a
// scan that ran with it. A database that fails a read is not trusted by
// either.
type readFailures struct {
	// mu guards the fields below.
	mu sync.Mutex

	// failed is the number of statements that failed.
	failed int

	// last is the error of the last one.
	last error
}

// record counts a statement that failed with err.
func (f *readFailures) record(err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.failed++
	f.last = err
}

// count returns the number of statements that failed so far.
func (f *readFailures) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.failed
}

// since returns the error of the last statement that failed after the
// count was taken, and nil when none did.
func (f *readFailures) since(count int) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.failed == count {
		return nil
	}
	return f.last
}

// watch has every statement of a database handle that fails counted. A
// row that is not there is no failure: gorm reports it as an error, and
// Grype reads it as an answer.
func (f *readFailures) watch(db *gorm.DB) error {
	failed := func(tx *gorm.DB) {
		if tx.Error != nil && !errors.Is(tx.Error, gorm.ErrRecordNotFound) {
			f.record(tx.Error)
			return
		}
		// A query for one row has its error in the row, for the one who
		// scans it. The migrator of gorm asks that way whether a table is
		// there, and takes a query that failed for a table that is not.
		if row, ok := tx.Statement.Dest.(*sql.Row); ok && row != nil && row.Err() != nil {
			f.record(row.Err())
		}
	}
	// The three kinds of statements that read: a query for records, a
	// query for rows, and a statement as it is written.
	callbacks := db.Callback()
	return errors.Join(
		callbacks.Query().Register(readFailuresCallback, failed),
		callbacks.Row().Register(readFailuresCallback, failed),
		callbacks.Raw().Register(readFailuresCallback, failed),
	)
}

var _ scanner.Database = (*Database)(nil)

// Configure validates and replaces the database source for future downloads.
func (e *Engine) Configure(config scanner.EngineConfig) (bool, error) {
	if config.Trivy != nil {
		return false, errors.New("the Grype engine does not take Trivy database settings")
	}
	var setting string
	if config.Grype != nil {
		setting = config.Grype.URL
	}
	listingURL, err := parseListingURL(setting)
	if err != nil {
		return false, err
	}
	transport, err := scanner.NewTransport(config.TLS, config.Proxy)
	if err != nil {
		return false, err
	}
	transport.ResponseHeaderTimeout = responseTimeout
	next := &databaseSource{
		listingURL: listingURL,
		client:     &http.Client{Transport: transport, CheckRedirect: checkRedirect},
		userAgent:  scanner.UserAgentFor(e.version),
	}
	if config.TLS != nil {
		next.tls = *config.TLS
	}
	if config.Proxy != nil {
		next.proxy = *config.Proxy
	}
	d := e.database
	d.mu.Lock()
	old := d.source
	if old != nil && old.listingURL.String() == listingURL.String() && old.tls == next.tls && old.proxy == next.proxy {
		d.mu.Unlock()
		return false, nil
	}
	d.source = next
	d.mu.Unlock()
	if old != nil {
		old.client.CloseIdleConnections()
	}
	return true, nil
}

func (d *Database) currentSource() *databaseSource {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.source
}

// parseListingURL resolves a listing file or base URL, defaulting to Anchore.
func parseListingURL(setting string) (*url.URL, error) {
	if setting == "" {
		setting = DefaultDatabaseURL
	}
	u, err := url.Parse(setting)
	if err != nil {
		return nil, errors.New("the database URL is not valid")
	}
	if (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" {
		return nil, errors.New("the database URL is not valid: it has to be an http or https URL")
	}
	if u.User != nil || strings.ContainsAny(setting, "?#") {
		return nil, errors.New("the database URL cannot have credentials, a query or a fragment")
	}
	if port := u.Port(); port != "" {
		if n, err := strconv.ParseUint(port, 10, 16); err != nil || n == 0 {
			return nil, errors.New("the database URL has an invalid port")
		}
	}
	if !strings.HasSuffix(u.Path, ".json") {
		u = u.JoinPath(fmt.Sprintf("v%d", v6.ModelVersion), distribution.LatestFileName)
	}
	return u, nil
}

// redacted returns a URL as an error and a log line can show it: without
// its user and password, and without its query, which can hold a token.
func redacted(u *url.URL) string {
	shown := *u
	shown.Opaque = ""
	shown.User = nil
	shown.RawQuery, shown.ForceQuery = "", false
	shown.Fragment = ""
	return shown.String()
}

// Latest reads the listing and returns the name of the newest build,
// which is the time it was built, such as 20261227T013122Z.
func (d *Database) Latest(ctx context.Context) (string, error) {
	archive, _, err := d.currentSource().listing(ctx)
	if err != nil {
		return "", err
	}
	return buildName(archive.Built.Time), nil
}

// buildName returns the name of the build that was made at a time.
func buildName(built time.Time) string {
	return built.UTC().Format(buildNameLayout)
}

// listing downloads the listing and returns the archive it names, with
// the URL that served the listing, which is not the URL of the setting
// when the server redirects.
func (s *databaseSource) listing(ctx context.Context) (*distribution.Archive, *url.URL, error) {
	ctx, cancel := context.WithTimeout(ctx, listingTimeout)
	defer cancel()
	resp, err := s.get(ctx, s.listingURL)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to download the database listing: %w", err)
	}
	defer resp.Body.Close()
	content, err := io.ReadAll(io.LimitReader(resp.Body, maxListingSize+1))
	if err != nil {
		return nil, nil, fmt.Errorf("failed to download the database listing: %w", err)
	}
	if len(content) > maxListingSize {
		return nil, nil, fmt.Errorf("the database listing is over the limit of %d bytes", maxListingSize)
	}

	latest, err := distribution.NewLatestFromReader(bytes.NewReader(content))
	if err != nil {
		return nil, nil, fmt.Errorf("failed to read the database listing: %w", err)
	}
	switch {
	case latest == nil:
		return nil, nil, errors.New("the database listing is empty")
	case latest.SchemaVersion.Model != v6.ModelVersion:
		return nil, nil, fmt.Errorf("the database listing is of schema %s, and this version of Grype reads schema %d",
			latest.SchemaVersion, v6.ModelVersion)
	case latest.Built.IsZero():
		return nil, nil, errors.New("the database listing has no build time")
	case !archiveRegexp.MatchString(path.Base(latest.Path)):
		return nil, nil, errors.New("the database listing names an archive that cannot be a file name")
	case !strings.HasPrefix(latest.Checksum, checksumPrefix) || scanner.ValidateDigest(latest.Checksum) != nil:
		return nil, nil, errors.New("the database listing has no sha256 checksum of the archive")
	}
	return &latest.Archive, resp.Request.URL, nil
}

// Download fetches the listed build, checks its checksum and imports it
// into dir. The archive and its unpacked files must fit together in maxBytes.
// Indexes added by the import are not counted: about 1.2 GB for Anchore's database.
func (d *Database) Download(ctx context.Context, build, dir string, maxBytes int64) error {
	source := d.currentSource()
	archive, listingURL, err := source.listing(ctx)
	if err != nil {
		return err
	}
	if newest := buildName(archive.Built.Time); newest != build {
		return fmt.Errorf("build %s is not in the database listing any more, the newest is %s", build, newest)
	}

	archivePath := filepath.Join(dir, path.Base(archive.Path))
	archiveLimit := min(d.maxArchiveSize, maxBytes)
	if err := source.fetch(ctx, archiveURL(listingURL, archive), archivePath, archive.Checksum, archiveLimit); err != nil {
		if archiveLimit < d.maxArchiveSize {
			err = overRoom(err, "which is the room that the volume has for the build")
		}
		return errors.Join(fmt.Errorf("failed to download the database archive: %w", err), removeFile(archivePath))
	}
	archiveInfo, err := os.Stat(archivePath)
	if err != nil {
		return errors.Join(err, removeFile(archivePath))
	}

	// Grype's import unpacks whatever the archive holds.
	unpackedLimit := min(d.maxUnpackedSize, maxBytes-archiveInfo.Size())
	if _, err := unpackedSize(ctx, archivePath, unpackedLimit); err != nil {
		if unpackedLimit < d.maxUnpackedSize {
			err = overRoom(err, "which is the room that the volume has for the build next to its archive")
		}
		return errors.Join(fmt.Errorf("failed to read the database archive: %w", err), removeFile(archivePath))
	}

	// Grype's import of a file: it unpacks the archive into a directory
	// under dir, adds the indexes, writes the checksum of the result and
	// renames the directory to dir/6. It needs no client.
	config := curatorConfig(dir)
	curator, err := installation.NewCurator(config, nil)
	if err != nil {
		return err
	}
	if err := curator.Import(archivePath); err != nil {
		return errors.Join(fmt.Errorf("failed to import the database archive: %w", err), removeFile(archivePath))
	}
	if err := removeFile(archivePath); err != nil {
		return err
	}

	// The name of a build is the time of the listing. The database has
	// a build time of its own, which is the one that Check returns.
	description, err := v6.ReadDescription(config.DBFilePath())
	if err != nil {
		return fmt.Errorf("failed to read the imported database: %w", err)
	}
	if imported := buildName(description.Built.Time); imported != build {
		return fmt.Errorf("the archive of build %s holds another build, %s", build, imported)
	}

	// The import does not watch ctx: a download whose time has passed
	// while it ran has not worked.
	return ctx.Err()
}

// sizeError is the error of an archive that is over a size limit, or
// whose files are.
type sizeError struct {
	text string
}

// Error returns the text of the error.
func (e *sizeError) Error() string {
	return e.text
}

// overRoom adds what the limit was to the error of an archive that is
// over a size limit, and returns any other error as it is.
func overRoom(err error, limit string) error {
	var tooLarge *sizeError
	if errors.As(err, &tooLarge) {
		return fmt.Errorf("%w, %s", err, limit)
	}
	return err
}

// archiveURL returns the URL of an archive of the listing, which names
// it relative to itself: to the URL that served the listing. The query of
// that URL is sent with the request for the archive too.
func archiveURL(listingURL *url.URL, archive *distribution.Archive) *url.URL {
	u := *listingURL
	u.Path = path.Join(path.Dir(u.Path), path.Clean(archive.Path))
	u.RawPath = ""
	return &u
}

// unpackedSize returns the size that the files of an archive have when
// Grype's import has unpacked them, and fails when it is over the limit.
// The import has no limit of its own, and the checksum of an archive says
// nothing of what it unpacks to. The archive is read as the import reads
// it (Grype 0.124.0, unarchive), without writing a file: the sizes are in
// the headers of the files, and the walk ends at the header that passes
// the limit.
func unpackedSize(ctx context.Context, archivePath string, limit int64) (int64, error) {
	archive, err := os.Open(archivePath)
	if err != nil {
		return 0, err
	}
	defer archive.Close()
	format, stream, err := archives.Identify(ctx, archivePath, archive)
	if err != nil {
		return 0, err
	}
	extractor, ok := format.(archives.Extractor)
	if !ok {
		return 0, errors.New("the archive is of a format that cannot be unpacked")
	}

	var size int64
	err = extractor.Extract(ctx, stream, func(_ context.Context, file archives.FileInfo) error {
		if file.IsDir() || file.LinkTarget != "" {
			return nil
		}
		size += file.Size()
		if size > limit {
			return &sizeError{text: fmt.Sprintf("the archive unpacks to more than the limit of %d bytes", limit)}
		}
		return nil
	})
	return size, err
}

// fetch downloads an archive to dst and verifies its size and SHA-256 checksum.
func (s *databaseSource) fetch(ctx context.Context, u *url.URL, dst, checksum string, limit int64) error {
	resp, err := s.get(ctx, u)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	tooLarge := &sizeError{text: fmt.Sprintf("the archive is over the limit of %d bytes", limit)}
	if resp.ContentLength > limit {
		return tooLarge
	}

	file, err := os.Create(dst)
	if err != nil {
		return err
	}
	hash := sha256.New()
	size, err := io.Copy(io.MultiWriter(file, hash), io.LimitReader(resp.Body, limit+1))
	if err := errors.Join(err, file.Close()); err != nil {
		return err
	}
	if size > limit {
		return tooLarge
	}
	if got := checksumPrefix + hex.EncodeToString(hash.Sum(nil)); got != checksum {
		return fmt.Errorf("the checksum of %s is %s and the listing says %s", redacted(resp.Request.URL), got, checksum)
	}
	return nil
}

// get starts the download of a URL and returns the answer, whose body
// the caller closes. The URL of the request of the answer is the one that
// served it, after the redirects.
func (s *databaseSource) get(ctx context.Context, u *url.URL) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, fmt.Errorf("GET %s: not a request", redacted(u))
	}
	req.Header.Set("User-Agent", s.userAgent)
	resp, err := s.client.Do(req)
	if err != nil {
		// A redirected request can have a token in its URL.
		var urlErr *url.Error
		if errors.As(err, &urlErr) {
			if resp != nil {
				// Only our CheckRedirect returns both a response and an error.
				return nil, fmt.Errorf("GET %s: %w", redacted(resp.Request.URL), urlErr.Err)
			}
			if failed, parseErr := url.Parse(urlErr.URL); parseErr == nil && failed.Host != "" {
				u = failed
			}
			err = urlErr.Err
			// net/http embeds the entire malformed Location in an untyped error.
			if strings.HasPrefix(err.Error(), "failed to parse Location header ") {
				err = errors.New("invalid redirect Location header")
			}
		}
		return nil, fmt.Errorf("GET %s: %w", redacted(u), err)
	}
	if resp.StatusCode != http.StatusOK {
		_ = resp.Body.Close()
		return nil, fmt.Errorf("GET %s: %d %s", redacted(resp.Request.URL), resp.StatusCode, http.StatusText(resp.StatusCode))
	}
	return resp, nil
}

// checkRedirect decides whether a download follows a redirect. No
// redirect leads from HTTPS to anything else, wherever the download
// started: a download that was asked for over HTTPS stays on HTTPS, and
// one that was asked for over HTTP and sent to HTTPS stays there too. The
// listing says which archive is the database and what its checksum is.
// The request that follows a redirect does not say where it comes from:
// the HTTP client of Go would send the URL of the request before it as
// the Referer, with its query.
func checkRedirect(req *http.Request, via []*http.Request) error {
	if len(via) >= maxRedirects {
		return fmt.Errorf("stopped after %d redirects", maxRedirects)
	}
	if len(via) > 0 && via[len(via)-1].URL.Scheme == "https" && req.URL.Scheme != "https" {
		return fmt.Errorf("refused the redirect from HTTPS to %s", redacted(req.URL))
	}
	req.Header.Del("Referer")
	return nil
}

// curatorConfig returns the settings of Grype's curator for the build in
// dir. The age of a build is not Grype's to judge here: the scanner
// applies the maximum age itself, before every scan.
func curatorConfig(dir string) installation.Config {
	return installation.Config{
		DBRootDir:        dir,
		ValidateAge:      false,
		ValidateChecksum: true,
	}
}

// removeFile removes a file. A file that is not there is not an error.
func removeFile(name string) error {
	if err := os.Remove(name); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

// Check verifies the build in dir as Grype does before a scan: the
// database is of the schema this version of Grype reads, and the file has
// the checksum that the import wrote next to it. Then it opens the build
// and reads from it. It returns the time Anchore built the database. The
// build stays open, for the scans that follow, until Close is called.
//
// Two more things are checked that Grype handles in other ways. The
// schema of the database has to be one with the known-exploited list and
// the EPSS scores: see minSchema. And the build has to be imported by
// this version of Grype or a newer one: see checkImport.
//
// The check fails with the error of ctx when ctx is done before it has
// passed: after the hashing and after the reads, which do not watch ctx.
func (d *Database) Check(ctx context.Context, dir string) (time.Time, error) {
	if err := ctx.Err(); err != nil {
		return time.Time{}, err
	}
	config := curatorConfig(dir)
	curator, err := installation.NewCurator(config, nil)
	if err != nil {
		return time.Time{}, err
	}
	// The status hashes the whole file, which takes about a second,
	// and cannot be stopped.
	status := curator.Status()
	if status.Error != nil {
		return time.Time{}, status.Error
	}
	if err := ctx.Err(); err != nil {
		return time.Time{}, err
	}

	build, err := d.openBuild(dir)
	if err != nil {
		return time.Time{}, err
	}
	metadata, err := build.reader.GetDBMetadata()
	if err != nil {
		return time.Time{}, fmt.Errorf("failed to read from the database: %w", err)
	}
	schema := schemaVersion{metadata.Model, metadata.Revision, metadata.Addition}
	if schema.less(minSchema) {
		return time.Time{}, fmt.Errorf("the database is of schema %s, which has no known-exploited list or no EPSS scores: "+
			"the oldest schema this program scans with is %s", schema, minSchema)
	}
	if err := checkImport(config.DBDirectoryPath(), schema); err != nil {
		return time.Time{}, err
	}
	providers, err := build.reader.AllProviders()
	if err != nil {
		return time.Time{}, fmt.Errorf("failed to read from the database: %w", err)
	}
	if len(providers) == 0 {
		return time.Time{}, errors.New("the database has no data of any provider")
	}
	// The reads do not watch ctx either. A check whose time was up
	// before it was done has not passed.
	if err := ctx.Err(); err != nil {
		return time.Time{}, err
	}
	return status.Built, nil
}

// checkImport fails for a database that an older version of Grype
// imported and that this version would build the indexes of again.
//
// The import adds the indexes that the Grype doing it knows, and writes
// the schema version of that Grype to import.json. Grype's curator builds
// the indexes again, in place, when a newer Grype opens such a database:
// when the version in import.json is older than the schema of the Grype
// that runs and no newer than the schema of the database
// (isRehydrationNeeded, Grype 0.124.0). The same rule is applied here, and
// the build fails its check instead: a build is never changed, the scanner
// removes it and downloads it again.
func checkImport(databaseDir string, schema schemaVersion) error {
	content, err := os.ReadFile(filepath.Join(databaseDir, v6.ImportMetadataFileName))
	if err != nil {
		return fmt.Errorf("failed to read what the import wrote: %w", err)
	}
	var metadata v6.ImportMetadata
	if err := json.Unmarshal(content, &metadata); err != nil {
		return fmt.Errorf("failed to read what the import wrote: %w", err)
	}
	importedBy, err := parseSchemaVersion(metadata.ClientVersion)
	if err != nil {
		return fmt.Errorf("failed to read what the import wrote: %w", err)
	}
	if importedBy.less(clientSchema) && !schema.less(importedBy) {
		return fmt.Errorf("the database was imported by a version of Grype of schema %s, older than this one, of schema %s: "+
			"its indexes have to be built again, so it has to be downloaded again", importedBy, clientSchema)
	}
	return nil
}

// Close closes the reader shared by the providers of the build in dir.
// The scanner calls it once no scan reads the build.
func (d *Database) Close(dir string) error {
	dir = filepath.Clean(dir)
	d.mu.Lock()
	build := d.open[dir]
	delete(d.open, dir)
	d.mu.Unlock()
	if build == nil {
		return nil
	}
	return build.reader.Close()
}

// openBuild returns the open build in dir, opening its reader and its
// first scan provider when needed. Check verifies the imported build.
func (d *Database) openBuild(dir string) (*openBuild, error) {
	dir = filepath.Clean(dir)
	d.mu.Lock()
	defer d.mu.Unlock()
	if build := d.open[dir]; build != nil {
		return build, nil
	}

	config := curatorConfig(dir)
	// SQLite is asked for a file that must exist, since Grype opens
	// the database so that a missing file is found at the first read.
	if _, err := os.Stat(config.DBFilePath()); err != nil {
		return nil, fmt.Errorf("no database in %s: %w", dir, err)
	}
	reader, err := v6.NewReader(v6.Config{DBDirPath: config.DBDirectoryPath()})
	if err != nil {
		return nil, fmt.Errorf("failed to open the database in %s: %w", dir, err)
	}
	// The handle of gorm is behind a method that is not in the interface
	// of a reader, which Grype itself reaches the same way. The
	// statements are counted from here on, before anything reads.
	handle, ok := reader.(databaseReader)
	if !ok {
		return nil, errors.Join(fmt.Errorf("the reader of Grype %s does not give out its database handle", grypeVersion()), reader.Close())
	}
	failures := &readFailures{}
	if err := failures.watch(handle.GetDB()); err != nil {
		return nil, errors.Join(fmt.Errorf("failed to watch the database in %s: %w", dir, err), reader.Close())
	}
	// The reader reads the date of the EPSS scores at the first lookup
	// of a score and keeps it, without a lock: two scans that start
	// together race for it (Grype 0.124.0). One lookup here has it
	// read before any scan gets the reader. When the lookup fails the
	// date is not kept and the scans would race for it again, so the
	// build is not opened. A database that has the table of the scores
	// and no score at all fails it too.
	if _, err := reader.GetEpss(epssProbe); err != nil {
		return nil, errors.Join(fmt.Errorf("failed to read the EPSS scores of the database in %s: %w", dir, err), reader.Close())
	}
	build := &openBuild{reader: reader, failures: failures}
	build.providers.New = func() any {
		r := &distributionReader{databaseReader: handle}
		provider, _ := v6.NewVulnerabilityProvider(r).(scanProvider)
		return &skippedLookups{scanProvider: provider, distribution: r, failures: failures}
	}
	lookups := build.providers.Get().(*skippedLookups)
	if lookups.scanProvider == nil {
		return nil, errors.Join(fmt.Errorf("the provider of Grype %s lacks a method that this program was written for", grypeVersion()), reader.Close())
	}
	build.providers.Put(lookups)
	// The provider reads the aliases of the architectures and the
	// search rules of the build when it is made, and keeps them. When
	// one of the two reads fails it takes the ones that are built into
	// Grype in their place, logs a warning and returns no error (Grype
	// 0.124.0, NewVulnerabilityProvider and GetSearchRules): the scans
	// of the build would search with rules that are not its own. So a
	// build that fails a statement while it is opened is not opened.
	if err := failures.since(0); err != nil {
		return nil, errors.Join(fmt.Errorf("failed to read the database in %s while opening it: %w", dir, err), reader.Close())
	}
	d.open[dir] = build
	return build, nil
}
