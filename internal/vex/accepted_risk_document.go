// Copyright 2026 Stefan Prodan.
// SPDX-License-Identifier: AGPL-3.0

package vex

import (
	"bytes"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"math/big"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/package-url/packageurl-go"
)

const (
	acceptedRiskNamespace = "https://fluxcd.controlplane.io/accepted-risks/"
	acceptedRiskContext   = acceptedRiskNamespace + "v1"
	maxRiskDuration       = 366 * 24 * time.Hour
)

var riskTimestamp = regexp.MustCompile(`^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{1,9})?(?:Z|[+-](?:[01]\d|2[0-3]):[0-5]\d)$`)
var riskImageURL = regexp.MustCompile(`^pkg:oci/[^/@?#]+(@[a-z0-9]+([+._-][a-z0-9]+)*(:|%3[Aa])[0-9a-f]+)?(\?repository_url=[^&#]+)?$`)

// ParseAcceptedRisks reads one JSON document. A skipped document returns nil entries;
// a usable empty document returns an empty slice. Kept and skipped entries consume budget.
func ParseAcceptedRisks(path string, data []byte, budget *Budget) ([]AcceptedRisk, []Skip, error) {
	if budget == nil {
		budget = &Budget{}
	}
	r := riskReader{path: path, index: -1, budget: budget}
	if utf8.RuneCountInString(path) > 256 {
		r.path = fmt.Sprintf("%.256s", path)
		r.skip(SkipDocument, "path", "document path exceeds 256 characters")
		return nil, r.skips, nil
	}
	raw := jsontext.Value(data)
	dec := jsontext.NewDecoder(bytes.NewBuffer(data))
	if err := dec.SkipValue(); err != nil {
		reason := "invalid JSON document"
		if errors.Is(err, jsontext.ErrDuplicateName) {
			reason = "duplicate field in JSON document"
		}
		r.skip(SkipDocument, "document", reason)
		return nil, r.skips, nil
	}
	if _, err := dec.ReadToken(); err != io.EOF {
		r.skip(SkipDocument, "document", "invalid JSON document")
		return nil, r.skips, nil
	}
	if raw.Kind() != '{' {
		r.skip(SkipDocument, "document", "expected a JSON object")
		return nil, r.skips, nil
	}
	header := readRiskObject(raw, "", "@context", "@id", "$schema", "role", "tooling", "version",
		"author", "timestamp", "last_updated", "accepted_risks")
	context := header.text("@context", 1, 0)
	if context != acceptedRiskContext {
		reason := "expected an accepted risks document"
		if version, ok := strings.CutPrefix(context, acceptedRiskNamespace); ok {
			reason = fmt.Sprintf("unsupported accepted risks version %.64q", version)
		}
		r.skip(SkipDocument, "@context", reason)
		return nil, r.skips, nil
	}
	defaults := AcceptedRisk{Path: path, Author: header.nonblank("author", 256)}
	defaults.Timestamp, defaults.start = header.instant("timestamp")
	if header.fields["@id"] != nil {
		header.text("@id", 1, 0)
	}
	for _, name := range []string{"role", "tooling", "$schema"} {
		if header.fields[name] != nil {
			header.text(name, 0, 0)
		}
	}
	if header.fields["last_updated"] != nil {
		header.instant("last_updated")
	}
	if v := header.fields["version"]; v != nil {
		version, ok := new(big.Rat).SetString(string(v))
		if !ok || !version.IsInt() || version.Sign() <= 0 {
			header.fail("version", "expected a positive integer")
		}
	}
	if header.problem != "" {
		r.skip(SkipDocument, header.field, header.problem)
		return nil, r.skips, nil
	}
	entries := r.list(&header, "accepted_risks", 0, 10_000, &budget.Statements)
	if r.overLimit {
		return nil, nil, ErrOverLimit
	}
	if header.problem != "" {
		r.skip(SkipDocument, header.field, header.problem)
		return nil, r.skips, nil
	}
	result := make([]AcceptedRisk, 0)
	for i, raw := range entries {
		r.index = i
		entry := defaults
		if r.readEntry(raw, &entry) {
			result = append(result, entry)
		}
		if r.overLimit {
			return nil, nil, ErrOverLimit
		}
	}
	return result, r.skips, nil
}

type riskReader struct {
	path      string
	index     int
	budget    *Budget
	skips     []Skip
	overLimit bool
}

func (r *riskReader) skip(kind SkipKind, field, reason string) {
	r.skips = append(r.skips, Skip{Kind: kind, Path: r.path, Statement: r.index,
		Field: field, Reason: field + ": " + reason})
}

func (r *riskReader) readEntry(raw jsontext.Value, entry *AcceptedRisk) bool {
	path := fmt.Sprintf("accepted_risks[%d]", r.index)
	obj := readRiskObject(raw, path, "vulnerability", "products", "reason", "expires", "author", "timestamp")
	entry.order = r.index
	if obj.fields["author"] != nil {
		entry.Author = obj.nonblank("author", 256)
	}
	if obj.fields["timestamp"] != nil {
		entry.Timestamp, entry.start = obj.instant("timestamp")
	}
	entry.Reason = obj.nonblank("reason", 1024)
	entry.Expires, entry.end = obj.instant("expires")
	if !entry.end.After(entry.start) {
		obj.fail("expires", "must be after the timestamp")
	} else if entry.end.After(entry.start.Add(maxRiskDuration)) {
		obj.fail("expires", "more than 366 days after the timestamp")
	}
	v := readRiskObject(obj.fields["vulnerability"], path+".vulnerability", "name", "aliases")
	entry.vulnerability.Name = v.text("name", 1, 128)
	if v.fields["aliases"] != nil {
		aliases := r.list(&v, "aliases", 0, 16, &r.budget.Entries)
		if v.problem == "" {
			for i, alias := range aliases {
				id := v.stringValue(fmt.Sprintf("aliases[%d]", i), alias, 1, 128)
				entry.vulnerability.Aliases = append(entry.vulnerability.Aliases, id)
			}
		}
	}
	if v.problem != "" && obj.problem == "" {
		obj.field, obj.problem = v.field, v.problem
	}
	products := r.list(&obj, "products", 1, 64, &r.budget.Entries)
	for i, raw := range products {
		// Even a rejected entry's products and subcomponents count toward the budget.
		r.readProduct(raw, fmt.Sprintf("%s.products[%d]", path, i), entry, obj.problem == "")
		if r.overLimit {
			return false
		}
	}
	if len(entry.images)+len(entry.packages) == 0 {
		obj.fail("products", "entry needs at least one usable product")
	}
	if obj.problem != "" {
		r.skip(SkipEntry, obj.field, obj.problem)
		return false
	}
	return true
}

func (r *riskReader) readProduct(raw jsontext.Value, path string, entry *AcceptedRisk, usableEntry bool) {
	obj := readRiskObject(raw, path, "@id", "subcomponents")
	var subs []jsontext.Value
	if obj.fields["subcomponents"] != nil {
		subs = r.list(&obj, "subcomponents", 1, 64, &r.budget.Entries)
	}
	if !usableEntry || r.overLimit {
		return
	}
	rawID := obj.packageID()
	id, field, reason := documentProduct(rawID, obj.fields["subcomponents"] != nil)
	if reason != "" {
		obj.fail(field, reason)
	} else if id.Type == packageurl.TypeOCI && !riskImageURL.MatchString(rawID) {
		obj.fail("@id", "expected pkg:oci/<name> with an optional digest and repository_url")
	}
	if obj.problem != "" {
		r.skip(SkipProduct, obj.field, obj.problem)
		return
	}
	if id.Type != packageurl.TypeOCI {
		entry.packages = append(entry.packages, id)
		return
	}
	image := imageProduct{purl: id}
	firstSkip := len(r.skips)
	for j, raw := range subs {
		sub := readRiskObject(raw, fmt.Sprintf("%s.subcomponents[%d]", path, j), "@id")
		pkg, reason := documentPURL(sub.packageID())
		if reason != "" {
			sub.fail("@id", reason)
		}
		if sub.problem != "" {
			r.skip(SkipProduct, sub.field, sub.problem)
		} else {
			image.subcomponents = append(image.subcomponents, pkg)
		}
	}
	if len(subs) > 0 && len(image.subcomponents) == 0 {
		// Losing every package must never turn this into a whole-image acceptance.
		r.skips = r.skips[:firstSkip]
		r.skip(SkipProduct, path+".subcomponents", "image product has no usable subcomponents")
		return
	}
	entry.images = append(entry.images, image)
}

// riskObject retains known fields of a validated JSON value and its first broken rule.
type riskObject struct {
	path, field, problem string
	fields               map[string]jsontext.Value
}

func readRiskObject(raw jsontext.Value, path string, names ...string) riskObject {
	obj := riskObject{path: path}
	if raw.Kind() != '{' {
		obj.fail("", "expected a JSON object")
		return obj
	}
	obj.fields = make(map[string]jsontext.Value, len(names))
	dec := jsontext.NewDecoder(bytes.NewBuffer(raw))
	_, _ = dec.ReadToken()
	for dec.PeekKind() != '}' {
		key, _ := dec.ReadToken()
		name := key.String()
		value := riskValue(dec, raw)
		if slices.Contains(names, name) {
			obj.fields[name] = value
		} else if name == "" {
			obj.fail(`""`, "empty field name")
		} else {
			obj.fail(fmt.Sprintf("%.64q", name), "unknown field")
		}
	}
	return obj
}

// riskValue keeps a view into the input because the decoder's value expires on the next read.
func riskValue(dec *jsontext.Decoder, raw jsontext.Value) jsontext.Value {
	value, _ := dec.ReadValue()
	end := dec.InputOffset()
	return raw[end-int64(len(value)) : end]
}

func (o *riskObject) fail(name, reason string) {
	if o.problem != "" {
		return
	}
	o.field = o.path
	if o.field != "" && name != "" {
		o.field += "."
	}
	o.field += name
	if o.field == "" {
		o.field = "document"
	}
	o.problem = reason
}

// list charges before retaining each item, including those in a mistyped or oversized entry.
func (r *riskReader) list(o *riskObject, name string, min, max int, allowance *int) []jsontext.Value {
	raw := o.fields[name]
	if raw.Kind() != '[' {
		o.fail(name, "expected a JSON list")
		return nil
	}
	dec := jsontext.NewDecoder(bytes.NewBuffer(raw))
	_, _ = dec.ReadToken()
	var items []jsontext.Value
	for dec.PeekKind() != ']' {
		if *allowance <= 0 {
			r.overLimit = true
			return nil
		}
		*allowance--
		items = append(items, riskValue(dec, raw))
	}
	if len(items) < min || len(items) > max {
		o.fail(name, fmt.Sprintf("expected %d to %d items", min, max))
	}
	return items
}

func (o *riskObject) stringValue(name string, value jsontext.Value, min, max int) string {
	if value.Kind() != '"' {
		o.fail(name, "expected a JSON string")
		return ""
	}
	var s string
	_ = json.Unmarshal(value, &s)
	if n := utf8.RuneCountInString(s); n < min {
		o.fail(name, "must not be empty")
	} else if max > 0 && n > max {
		o.fail(name, fmt.Sprintf("exceeds %d characters", max))
	}
	return s
}

func (o *riskObject) text(name string, min, max int) string {
	return o.stringValue(name, o.fields[name], min, max)
}

func (o *riskObject) nonblank(name string, max int) string {
	s := o.text(name, 1, max)
	if strings.TrimSpace(s) == "" {
		o.fail(name, "must not be blank")
	}
	return s
}

func (o *riskObject) packageID() string {
	id := o.text("@id", 1, 512)
	if !strings.HasPrefix(id, "pkg:") || strings.HasPrefix(id, "pkg:/") {
		o.fail("@id", "expected pkg:<type>/<name>")
	}
	return id
}

func (o *riskObject) instant(name string) (string, time.Time) {
	s := o.text(name, 1, 64)
	if o.problem != "" {
		return s, time.Time{}
	}
	ts, err := time.Parse(time.RFC3339, s)
	if err != nil || !riskTimestamp.MatchString(s) {
		o.fail(name, "expected an RFC 3339 timestamp with a time zone and at most nine fractional digits")
		return s, time.Time{}
	}
	return s, ts
}
