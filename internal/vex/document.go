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
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/package-url/packageurl-go"

	fluxcdv1 "github.com/controlplaneio-fluxcd/flux-scanner/api/v1"
)

const (
	openVEXNamespace         = "https://openvex.dev/ns"
	openVEXContext           = openVEXNamespace + "/v0.2.0"
	statusAffected           = "affected"
	statusUnderInvestigation = "under_investigation"
)

var imageDigest = regexp.MustCompile(`^[a-z0-9]+([+._-][a-z0-9]+)*:[0-9a-f]+$`)
var documentJSON = json.JoinOptions(jsontext.AllowDuplicateNames(true), jsontext.AllowInvalidUTF8(true))

// Document holds the usable statements of an OpenVEX document from a source artifact.
type Document struct {
	// Path is the path of the document in the artifact.
	Path       string
	statements []sourceStatement
}

// Len returns the number of statements the document keeps.
func (d *Document) Len() int {
	return len(d.statements)
}

// sourceStatement holds a document statement with its usable products and effective timestamp.
type sourceStatement struct {
	statement fluxcdv1.VEXStatement
	status    fluxcdv1.VEXStatus
	images    []imageProduct
	packages  []packageurl.PackageURL
	timestamp time.Time
}

// SkipKind identifies the part of a document that could not be used.
type SkipKind int

const (
	SkipDocument SkipKind = iota
	SkipStatement
	// SkipProduct counts both products and subcomponents.
	SkipProduct
	SkipEntry
)

// Skip identifies a broken rule and the field that broke it.
type Skip struct {
	Kind      SkipKind
	Path      string
	Statement int    // Statement or accepted risk index; -1 for a document.
	Field     string // Relative to the statement or accepted risk; empty for a skip of the whole item.
	Reason    string
}

// Budget bounds statements (or accepted risks) and their products, subcomponents and aliases.
// Each source uses a separate budget.
type Budget struct {
	Statements int
	Entries    int
}

// ErrOverLimit means the next statement or entry would exceed the remaining budget.
var ErrOverLimit = errors.New("document exceeds the remaining budget")

// ParseDocument reads one JSON file, returning nil for other formats and reporting unusable
// OpenVEX content as skips. It charges the budget for both kept and skipped entries;
// a nil budget has no remaining allowance.
func ParseDocument(path string, data []byte, budget *Budget) (*Document, []Skip, error) {
	header, ok := readHeader(data)
	if !ok || !strings.HasPrefix(header.context, openVEXNamespace) {
		return nil, nil, nil
	}
	var field, reason string
	switch {
	case utf8.RuneCountInString(path) > 256:
		path = fmt.Sprintf("%.256s", path)
		field, reason = "path", "document path exceeds 256 characters"
	case header.context != openVEXContext:
		field, reason = "@context", fmt.Sprintf("unsupported OpenVEX context %.64q", header.context)
	case header.invalidTimestamp:
		field, reason = "timestamp", "document timestamp must be a string"
	case header.statements != nil && header.statements.Kind() != '[' && header.statements.Kind() != 'n':
		field, reason = "statements", "statements must be a list or null"
	}
	if reason != "" {
		return nil, []Skip{{Kind: SkipDocument, Path: path, Statement: -1, Field: field, Reason: reason}}, nil
	}

	doc := &Document{Path: path}
	if header.statements.Kind() != '[' {
		return doc, nil, nil
	}
	if budget == nil {
		budget = &Budget{}
	}
	docTime, timeErr := time.Parse(time.RFC3339, header.timestamp)
	reader := statementReader{budget: budget}
	options := json.WithUnmarshalers(json.UnmarshalFromFunc(reader.checkType))
	dec := jsontext.NewDecoder(bytes.NewBuffer(header.statements), documentJSON)
	_, _ = dec.ReadToken() // readHeader has validated the list.
	var skips []Skip
	for i := 0; dec.PeekKind() != ']'; i++ {
		if budget.Statements <= 0 {
			return nil, nil, ErrOverLimit
		}
		budget.Statements--
		reader.skip = Skip{Kind: SkipStatement, Path: path, Statement: i}
		var st documentStatement
		if err := json.UnmarshalDecode(dec, &st, options); err != nil {
			// Syntax was checked by readHeader; the only decoding error is the entry limit.
			return nil, nil, ErrOverLimit
		}
		s := sourceStatement{statement: st.VEXStatement, timestamp: docTime}
		s.statement.Timestamp = header.timestamp
		if st.Timestamp != nil {
			s.statement.Timestamp = *st.Timestamp
		}
		if reader.skip.Reason == "" {
			s.validate(header.timestamp, timeErr == nil, &reader.skip, &skips)
		}
		if reader.skip.Reason != "" {
			skips = append(skips, reader.skip)
		} else {
			doc.statements = append(doc.statements, s)
		}
	}
	return doc, skips, nil
}

// documentHeader holds the metadata and a view of the statements in the input bytes.
type documentHeader struct {
	context          string
	timestamp        string
	invalidTimestamp bool
	statements       jsontext.Value
}

// readHeader checks the complete JSON object before any statement can consume budget.
func readHeader(data []byte) (documentHeader, bool) {
	var h documentHeader
	dec := jsontext.NewDecoder(bytes.NewBuffer(data), documentJSON)
	if token, err := dec.ReadToken(); err != nil || token.Kind() != '{' {
		return h, false
	}
	for dec.PeekKind() != '}' {
		key, err := dec.ReadToken()
		if err != nil {
			return h, false
		}
		name := key.String()
		value, err := dec.ReadValue()
		if err != nil {
			return h, false
		}
		switch name {
		case "@context":
			h.context = ""
			if value.Kind() == '"' {
				_ = json.Unmarshal(value, &h.context, documentJSON)
			}
		case "timestamp":
			h.invalidTimestamp = value.Kind() != '"'
			if !h.invalidTimestamp {
				_ = json.Unmarshal(value, &h.timestamp, documentJSON)
			}
		case "statements":
			// The decoder's value expires at the next read. Keep the original bytes.
			end := dec.InputOffset()
			h.statements = data[end-int64(len(value)) : end]
		}
	}
	if _, err := dec.ReadToken(); err != nil {
		return h, false
	}
	_, err := dec.ReadToken()
	return h, err == io.EOF
}

// documentStatement distinguishes a missing or null timestamp from an explicit empty string.
type documentStatement struct {
	fluxcdv1.VEXStatement
	Timestamp *string `json:"timestamp"`
}

// statementReader checks types and charges list entries during a single API statement decode.
type statementReader struct {
	budget *Budget
	skip   Skip
}

// checkType lets the API decoder handle well-typed fields, and consumes a mistyped field
// so the remaining entries of even a skipped statement count toward the limit.
func (r *statementReader) checkType(dec *jsontext.Decoder, dst any) error {
	depth := dec.StackDepth()
	if parent, _ := dec.StackIndex(depth); parent == '[' && depth > 1 {
		if r.budget.Entries <= 0 {
			return ErrOverLimit
		}
		r.budget.Entries--
	}
	var kind jsontext.Kind
	var reason string
	switch dst.(type) {
	case *documentStatement, *fluxcdv1.VEXProduct, *fluxcdv1.VEXSubcomponent, *fluxcdv1.VEXVulnerability:
		kind, reason = '{', "expected a JSON object"
	case *[]fluxcdv1.VEXProduct, *[]fluxcdv1.VEXSubcomponent, *[]string:
		kind, reason = '[', "expected a JSON list"
	default:
		kind, reason = '"', "expected a JSON string"
	}
	if k := dec.PeekKind(); k == kind || k == 'n' {
		if v, ok := dst.(*fluxcdv1.VEXVulnerability); ok {
			// The decoder merges repeated objects; only the last vulnerability applies.
			*v = fluxcdv1.VEXVulnerability{}
		}
		return errors.ErrUnsupported
	}
	if err := dec.SkipValue(); err != nil {
		return err
	}
	if r.skip.Reason == "" {
		r.skip.Field, r.skip.Reason = statementField(dec.StackPointer()), reason
	}
	return nil
}

// statementField formats the decoder's pointer to a known API field as a NewMatcher field path.
func statementField(pointer jsontext.Pointer) string {
	var field strings.Builder
	// The first token is the statement index, which Skip reports separately.
	_, path, _ := strings.Cut(strings.TrimPrefix(string(pointer), "/"), "/")
	if path == "" {
		return ""
	}
	for token := range strings.SplitSeq(path, "/") {
		if _, err := strconv.Atoi(token); err == nil {
			fmt.Fprintf(&field, "[%s]", token)
		} else {
			if field.Len() != 0 {
				field.WriteByte('.')
			}
			field.WriteString(token)
		}
	}
	return field.String()
}

// validate keeps usable products and records the first rule the statement itself breaks.
func (s *sourceStatement) validate(docTimestamp string, validTime bool, skip *Skip, skips *[]Skip) {
	st := &s.statement
	s.status = st.Status
	if st.Vulnerability.Name == "" {
		skip.Field, skip.Reason = "vulnerability.name", "vulnerability name is required"
		return
	}
	if !suppresses(s.status) && s.status != statusAffected && s.status != statusUnderInvestigation {
		skip.Field, skip.Reason = "status", fmt.Sprintf("unknown OpenVEX status %.64q", st.Status)
		return
	}
	original := st.Products
	st.Products = nil
	for i, product := range original {
		if s.keepProduct(&product, i, *skip, skips) {
			st.Products = append(st.Products, product)
		}
	}
	if len(st.Products) == 0 {
		skip.Field, skip.Reason = "products", "statement needs at least one usable product"
		return
	}
	if st.Timestamp != docTimestamp {
		ts, err := time.Parse(time.RFC3339, st.Timestamp)
		s.timestamp, validTime = ts, err == nil
	}
	if !validTime {
		skip.Field, skip.Reason = "timestamp", "statement needs an RFC 3339 timestamp"
		return
	}
	if suppresses(s.status) {
		skip.Field, skip.Reason = checkText(st)
	}
}

// keepProduct checks a product before its subcomponents and adds only what can match.
func (s *sourceStatement) keepProduct(product *fluxcdv1.VEXProduct, i int, skip Skip, skips *[]Skip) bool {
	field := fmt.Sprintf("products[%d]", i)
	skip.Kind = SkipProduct
	report := func(suffix, reason string) {
		skip.Field, skip.Reason = field+suffix, reason
		*skips = append(*skips, skip)
	}
	purl, suffix, reason := documentProduct(product.ID, len(product.Subcomponents) > 0)
	if reason != "" {
		report("."+suffix, reason)
		return false
	}
	if purl.Type != packageurl.TypeOCI {
		s.packages = append(s.packages, purl)
		return true
	}
	image := imageProduct{purl: purl}
	firstSkip := len(*skips)
	subs := product.Subcomponents
	product.Subcomponents = nil
	for j, sub := range subs {
		pkg, reason := documentPURL(sub.ID)
		if reason != "" {
			report(fmt.Sprintf(".subcomponents[%d].@id", j), reason)
			continue
		}
		image.subcomponents = append(image.subcomponents, pkg)
		product.Subcomponents = append(product.Subcomponents, sub)
	}
	if len(subs) > 0 && len(image.subcomponents) == 0 {
		// A product skipped as a whole gets one skip and must not match the whole image.
		*skips = (*skips)[:firstSkip]
		report(".subcomponents", "image product has no usable subcomponents")
		return false
	}
	s.images = append(s.images, image)
	return true
}

// documentProduct parses an image or package product, reporting the field that makes it unusable.
func documentProduct(id string, hasSubcomponents bool) (packageurl.PackageURL, string, string) {
	purl, reason := documentPURL(id)
	if reason != "" {
		return purl, "@id", reason
	}
	if purl.Type == packageurl.TypeOCI {
		return purl, "@id", unusableImage(&purl)
	}
	if hasSubcomponents {
		return purl, "subcomponents", "a package product cannot have subcomponents"
	}
	return purl, "", ""
}

// documentPURL bounds both the input to the package URL parser and the value in a skip.
func documentPURL(id string) (packageurl.PackageURL, string) {
	if utf8.RuneCountInString(id) > 512 {
		return packageurl.PackageURL{}, fmt.Sprintf("package URL %.64q exceeds 512 characters", id)
	}
	purl, err := parsePURL(id)
	if err != nil {
		return packageurl.PackageURL{}, fmt.Sprintf("%.64q %s", id, err.rule)
	}
	return purl, ""
}

// unusableImage reports constraints a pod's image reference cannot satisfy.
func unusableImage(purl *packageurl.PackageURL) string {
	if purl.Namespace != "" {
		return "image product cannot have a namespace"
	}
	if purl.Subpath != "" {
		return "image product cannot have a subpath"
	}
	for _, q := range purl.Qualifiers {
		if q.Key != qualifierRepositoryURL {
			return fmt.Sprintf("unsupported image qualifier %.64q", q.Key)
		}
	}
	if purl.Version != "" && !imageDigest.MatchString(purl.Version) {
		return "image version must be a digest"
	}
	return ""
}

// checkText applies the API's justification and impact statement rules to a suppression.
func checkText(st *fluxcdv1.VEXStatement) (string, string) {
	switch st.Justification {
	case "":
		if st.Status == fluxcdv1.VEXStatusNotAffected && st.ImpactStatement == "" {
			return "", "not_affected needs a justification or an impact statement"
		}
	case fluxcdv1.VEXComponentNotPresent, fluxcdv1.VEXVulnerableCodeNotPresent,
		fluxcdv1.VEXVulnerableCodeNotInExecutePath, fluxcdv1.VEXVulnerableCodeCannotBeControlledByAdversary,
		fluxcdv1.VEXInlineMitigationsAlreadyExist:
		if st.Status != fluxcdv1.VEXStatusNotAffected {
			return "justification", "justification is only allowed with not_affected"
		}
	default:
		return "justification", fmt.Sprintf("unknown justification %.64q", st.Justification)
	}
	if utf8.RuneCountInString(st.ImpactStatement) > 1024 {
		return "impact_statement", "impact statement exceeds 1024 characters"
	}
	return "", ""
}
