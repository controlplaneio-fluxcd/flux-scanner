// Copyright 2026 Stefan Prodan.
// SPDX-License-Identifier: AGPL-3.0

package vex

import (
	"fmt"
	"strings"

	"github.com/package-url/packageurl-go"
)

// rawPURL holds the parts of a package URL as they are written,
// before the parser decodes and normalizes them.
type rawPURL struct {
	// path is the scheme, the type, the namespace, the name and the version.
	path string

	// qualifiers is what follows the question mark.
	qualifiers string

	// subpath is what follows the number sign.
	subpath string

	// hasQualifiers is true when the package URL has a question mark.
	hasQualifiers bool

	// hasSubpath is true when the package URL has a number sign.
	hasSubpath bool
}

// splitPURL splits a package URL where the parser does.
func splitPURL(id string) rawPURL {
	var raw rawPURL
	raw.path, raw.subpath, raw.hasSubpath = strings.Cut(id, "#")
	raw.path, raw.qualifiers, raw.hasQualifiers = strings.Cut(raw.path, "?")
	return raw
}

// purlError keeps the failed rule separate from the input and the parser's diagnostic.
type purlError struct {
	id, rule string
	cause    error
}

func (e *purlError) Error() string {
	if e.cause != nil {
		return fmt.Sprintf("%q %s: %v", e.id, e.rule, e.cause)
	}
	return fmt.Sprintf("%q %s", e.id, e.rule)
}

func (e *purlError) Unwrap() error { return e.cause }

// parsePackage parses the package URL of a finding, and the one of a
// statement before parsePURL checks it further.
//
// The parser lower-cases the names of the types whose names do not depend on
// the letter case, such as the path of a Go module. That is kept on purpose:
// the package URL specification defines those as the same package.
//
// A slash that is percent-encoded in the type, the namespace, the name or
// the subpath is refused. Decoded, pkg:generic/a%2Fb/lib and
// pkg:generic/a/b/lib would compare as the same package.
func parsePackage(id string) (packageurl.PackageURL, *purlError) {
	purl, err := packageurl.FromString(id)
	if err != nil {
		return packageurl.PackageURL{}, &purlError{id, "is not a package URL", err}
	}

	raw := splitPURL(id)
	name := raw.path
	if purl.Version != "" {
		// The version is what follows the last at sign, and it is compared as
		// a whole, so a slash in it cannot move from one part to another.
		name = raw.path[:strings.LastIndex(raw.path, "@")]
	}
	if hasEncodedSlash(name) || hasEncodedSlash(raw.subpath) {
		return packageurl.PackageURL{}, &purlError{id, "has a percent-encoded slash in its name or subpath", nil}
	}
	return purl, nil
}

// parsePURL parses the package URL of a product or of a subcomponent.
//
// A constraint that is written but empty is refused: an at sign without a
// version, a qualifier without a value and a number sign without a subpath.
// The parser drops them, and the package URL would then match more than what
// was written: pkg:golang/stdlib@ every version, and
// pkg:oci/valkey?repository_url= the image in every registry.
//
// The repository_url qualifier of an image is brought to the form in which
// it is compared, see normalizeRepository.
func parsePURL(id string) (packageurl.PackageURL, *purlError) {
	purl, err := parsePackage(id)
	if err != nil {
		return packageurl.PackageURL{}, err
	}

	raw := splitPURL(id)
	if strings.HasSuffix(raw.path, "@") {
		return packageurl.PackageURL{}, &purlError{id, "has an empty version", nil}
	}
	if raw.hasQualifiers {
		for qualifier := range strings.SplitSeq(raw.qualifiers, "&") {
			if _, value, _ := strings.Cut(qualifier, "="); value == "" {
				return packageurl.PackageURL{}, &purlError{id, "has a qualifier without a value", nil}
			}
		}
	}
	if raw.hasSubpath && purl.Subpath == "" {
		return packageurl.PackageURL{}, &purlError{id, "has an empty subpath", nil}
	}

	if purl.Type != packageurl.TypeOCI {
		return purl, nil
	}
	for i := range purl.Qualifiers {
		if purl.Qualifiers[i].Key != qualifierRepositoryURL {
			continue
		}
		repository, err := normalizeRepository(purl.Qualifiers[i].Value)
		if err != nil {
			return packageurl.PackageURL{}, &purlError{id, "has a " + qualifierRepositoryURL + " that is not a registry and repository", err}
		}
		purl.Qualifiers[i].Value = repository
	}
	return purl, nil
}

// hasEncodedSlash says whether a part of a package URL, as it is written,
// holds a percent-encoded slash.
func hasEncodedSlash(part string) bool {
	return strings.Contains(strings.ToLower(part), "%2f")
}

// matchPURL says whether the package URL of a statement matches the one of a
// finding. The type, the namespace and the name must be equal. The version,
// the subpath and the qualifiers of the statement are constraints: each one
// it has must be on the package URL of the finding with the same value, and
// the ones it does not have are not compared. A leading v before a digit is
// ignored in a version, on both sides.
//
// A statement that asks for more than the finding shows does not match,
// so a difference in how the engines write a package fails to suppress
// and never suppresses too much.
func matchPURL(statement, finding *packageurl.PackageURL) bool {
	if statement.Type != finding.Type ||
		statement.Namespace != finding.Namespace ||
		statement.Name != finding.Name {
		return false
	}
	if statement.Version != "" && trimV(statement.Version) != trimV(finding.Version) {
		return false
	}
	if statement.Subpath != "" && statement.Subpath != finding.Subpath {
		return false
	}
	for _, want := range statement.Qualifiers {
		if !hasQualifier(finding.Qualifiers, want) {
			return false
		}
	}
	return true
}

// matchAny says whether one of the package URLs
// of a statement matches the one of a finding.
func matchAny(statements []packageurl.PackageURL, finding *packageurl.PackageURL) bool {
	for i := range statements {
		if matchPURL(&statements[i], finding) {
			return true
		}
	}
	return false
}

// trimV returns a version without its leading v, when a digit follows the v:
// Trivy writes the Go standard library as stdlib@v1.27.4 and Grype as
// stdlib@1.27.4. A version such as vnext is returned as it is, so what is
// returned for a version is never empty.
func trimV(version string) string {
	if len(version) > 1 && version[0] == 'v' && version[1] >= '0' && version[1] <= '9' {
		return version[1:]
	}
	return version
}

// hasQualifier says whether the qualifiers hold the given key with the given value.
func hasQualifier(qualifiers packageurl.Qualifiers, want packageurl.Qualifier) bool {
	for _, q := range qualifiers {
		if q.Key == want.Key {
			return q.Value == want.Value
		}
	}
	return false
}
