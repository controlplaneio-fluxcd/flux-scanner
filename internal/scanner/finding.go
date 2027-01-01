// Copyright 2026 Stefan Prodan.
// SPDX-License-Identifier: AGPL-3.0

// Package scanner holds what the scanners of the two engines share.
package scanner

import (
	"cmp"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/package-url/packageurl-go"

	fluxcdv1 "github.com/controlplaneio-fluxcd/flux-scanner/api/v1"
)

// FixState says whether a finding has a fix.
type FixState string

const (
	// FixStateFixed is the state of a finding with a fixed version.
	FixStateFixed FixState = "fixed"

	// FixStateNotFixed is the state of a finding with no fixed version yet.
	FixStateNotFixed FixState = "not-fixed"

	// FixStateWontFix is the state of a finding that will get no fix.
	FixStateWontFix FixState = "wont-fix"

	// FixStateUnknown is the state of a finding when the engine does not say.
	FixStateUnknown FixState = "unknown"
)

// EndOfLifeID is the ID of the finding that an engine reports for an image
// whose distribution is past its end of life, in place of a CVE. The
// distribution gets no security updates, and no advisories either: its
// packages can have few findings and be vulnerable all the same. The
// finding is critical and will get no fix, its package is the family of
// the distribution, such as debian, and its version is the release.
const EndOfLifeID = "END-OF-LIFE"

// EndOfLifeFinding returns the first finding of a scan of a distribution
// past its end of life.
func EndOfLifeFinding(family, release string) Finding {
	return Finding{
		ID:       EndOfLifeID,
		Severity: fluxcdv1.SeverityCritical,
		State:    FixStateWontFix,
		Package:  cutName(family),
		Version:  cutName(release),
	}
}

// DistributionName names a distribution without advisories, or returns
// "unknown" when the SBOM does not name the family.
func DistributionName(family, release string) string {
	if family == "" {
		return "unknown"
	}
	return ImageDistribution(family, release, "")
}

// DistributionNamespace returns the most common OS package namespace,
// choosing the alphabetically first on a tie. It is empty if none qualify.
func DistributionNamespace(purls []string) string {
	counts := make(map[string]int)
	for _, raw := range purls {
		p, err := packageurl.FromString(raw)
		if err != nil || p.Namespace == "" {
			continue
		}
		switch p.Type {
		case packageurl.TypeDebian, packageurl.TypeApk, packageurl.TypeRPM, packageurl.TypeAlpm:
			counts[p.Namespace]++
		}
	}
	var namespace string
	var most int
	for name, count := range counts {
		if count > most || (count == most && name < namespace) {
			namespace, most = name, count
		}
	}
	return namespace
}

// ImageDistribution names a known image distribution by its OS package namespace
// and release, falling back to the engine's family when no package names it.
func ImageDistribution(family, release, namespace string) string {
	if family == "" {
		return ""
	}
	return strings.TrimSpace(cutName(cmp.Or(namespace, family)) + " " + cutName(release))
}

// cutName keeps at most 64 bytes of an image's namespace, family or release,
// leaving out a character that the cut splits.
func cutName(name string) string {
	const limit = 64
	if len(name) <= limit {
		return name
	}
	return strings.ToValidUTF8(name[:limit], "")
}

// Finding is one vulnerability in one package of an image, in the format
// that both engines are mapped to. What an engine does not know is left
// out, it is not set to zero.
type Finding struct {
	// ID is the ID the vulnerability database gives the finding:
	// a CVE, or an ID of the database such as GO-2026-7052.
	ID string `json:"id"`

	// Aliases holds the other IDs of the same vulnerability.
	Aliases []string `json:"aliases,omitempty"`

	// Severity is one of the five severities of the API.
	Severity fluxcdv1.Severity `json:"severity"`

	// State says whether the finding has a fix.
	State FixState `json:"state"`

	// Package is the name of the package.
	Package string `json:"package"`

	// Version is the installed version of the package.
	Version string `json:"version"`

	// Fix holds the versions that fix the finding.
	Fix []string `json:"fix,omitempty"`

	// PURL is the package URL of the package, as the engine writes it.
	PURL string `json:"purl,omitempty"`

	// Type is the type in the package URL, such as deb, apk or golang.
	Type string `json:"type,omitempty"`

	// Location is the file in the image where the package was found.
	Location string `json:"location,omitempty"`

	// EPSS is the EPSS probability in percent.
	// It is nil when the engine has no score for the finding.
	EPSS *float64 `json:"epss,omitempty"`

	// KEV is true when the finding is in the known-exploited list.
	// An engine without that list leaves it false.
	KEV bool `json:"kev,omitempty"`

	// Risk is the risk score of the engine.
	// It is nil when the engine has no such score.
	Risk *float64 `json:"risk,omitempty"`

	// Published is the publication time of the engine's vulnerability record, if known.
	Published *time.Time `json:"published,omitempty"`
}

// Validate checks that the finding has the fields every finding
// must have, and that its severity and its state are known values.
func (f Finding) Validate() error {
	var errs []error
	if f.ID == "" {
		errs = append(errs, errors.New("id is empty"))
	}
	if f.Package == "" {
		errs = append(errs, errors.New("package is empty"))
	}
	switch f.Severity {
	case fluxcdv1.SeverityCritical, fluxcdv1.SeverityHigh, fluxcdv1.SeverityMedium,
		fluxcdv1.SeverityLow, fluxcdv1.SeverityUnknown:
	default:
		errs = append(errs, fmt.Errorf("severity %q is not known", f.Severity))
	}
	switch f.State {
	case FixStateFixed, FixStateNotFixed, FixStateWontFix, FixStateUnknown:
	default:
		errs = append(errs, fmt.Errorf("state %q is not known", f.State))
	}
	return errors.Join(errs...)
}

// ParseSeverity maps the severity of an engine to one of the five severities
// of the API. The letter case is ignored, negligible becomes low, and a value
// that is not known becomes unknown.
func ParseSeverity(s string) fluxcdv1.Severity {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "critical":
		return fluxcdv1.SeverityCritical
	case "high":
		return fluxcdv1.SeverityHigh
	case "medium":
		return fluxcdv1.SeverityMedium
	case "low", "negligible":
		return fluxcdv1.SeverityLow
	default:
		return fluxcdv1.SeverityUnknown
	}
}
