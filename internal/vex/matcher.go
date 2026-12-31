// Copyright 2026 Stefan Prodan.
// SPDX-License-Identifier: AGPL-3.0

// Package vex matches image findings against VEX statements and accepted risks.
package vex

import (
	"errors"
	"fmt"
	"slices"

	"github.com/package-url/packageurl-go"

	fluxcdv1 "github.com/controlplaneio-fluxcd/flux-scanner/api/v1"
	"github.com/controlplaneio-fluxcd/flux-scanner/internal/scanner"
)

// Matcher matches the findings of images against the VEX statements of one
// namespace. It parses the package URLs of the statements once, when it is
// built. A match does not change it, so it can be used by several goroutines.
type Matcher struct {
	statements []statement
}

// statement is a VEX statement with its package URLs parsed.
type statement struct {
	// source is the statement as it was given to NewMatcher.
	source *fluxcdv1.VEXStatement

	// images holds the products that are images.
	images []imageProduct

	// packages holds the products that are packages.
	packages []packageurl.PackageURL
}

// imageProduct is a product that is an image.
type imageProduct struct {
	// purl is the package URL of the image, of the type oci.
	purl packageurl.PackageURL

	// subcomponents holds the packages the product is about.
	// When empty, the product is about every package of the image.
	subcomponents []packageurl.PackageURL
}

// NewMatcher returns a Matcher for the statements of a namespace, which are
// given in the order of the spec. The statements are copied.
//
// It fails when an @id of a product or of a subcomponent is not a package URL
// that can be matched, which the CRD cannot check: one that cannot be parsed,
// one with an empty version, qualifier or subpath, and an image whose
// repository_url qualifier is not a registry and repository. The error names
// the field of every failure, such as vex[2].products[0].@id, and no Matcher
// is returned.
//
// A statement with a status that does not suppress never matches.
// Its package URLs are checked like the others.
func NewMatcher(statements []fluxcdv1.VEXStatement) (*Matcher, error) {
	m := &Matcher{statements: make([]statement, 0, len(statements))}
	var errs []error
	for i := range statements {
		images, packages, productErrs := parseProducts(statements[i].Products)
		for _, err := range productErrs {
			errs = append(errs, fmt.Errorf("vex[%d].%w", i, err))
		}
		if !suppresses(statements[i].Status) {
			continue
		}
		m.statements = append(m.statements, statement{
			source:   statements[i].DeepCopy(),
			images:   images,
			packages: packages,
		})
	}
	if len(errs) > 0 {
		return nil, errors.Join(errs...)
	}
	return m, nil
}

// Match returns the statement that suppresses a finding of an image,
// or nil when no statement does. The image is the reference the pod names,
// such as docker.io/valkey/valkey:8.1@sha256:..., with a tag, a digest or both.
//
// The returned statement is the copy the Matcher keeps, on purpose: every
// finding a statement suppresses gets the same pointer, and nothing is
// copied for each match. It must not be changed.
//
// A statement suppresses the finding when its vulnerability and one of its
// products match:
//
//   - The vulnerability matches when the name of the statement is the ID or
//     one of the aliases of the finding, or when one of the aliases of the
//     statement is the ID of the finding.
//   - A package as the product matches the package URL of the finding,
//     in every image.
//   - An image as the product matches the image the pod names. With
//     subcomponents, one of them must also match the package URL of the
//     finding. Without, the product applies to every package of the image.
//
// When several statements match, the image is tried as the product before
// the package, and the first statement in the order of the spec is taken.
// The timestamps of the statements play no part.
//
// What cannot be parsed never matches. With an image reference that cannot be
// parsed no image product matches, and with a finding whose package URL is
// empty or cannot be parsed no package and no subcomponent matches.
func (m *Matcher) Match(image string, finding scanner.Finding) *fluxcdv1.VEXStatement {
	candidates := m.candidates(&finding)
	if len(candidates) == 0 {
		return nil
	}

	products := productsOfFinding(image, finding.PURL)
	for _, s := range candidates {
		if products.matchesImage(s.images) {
			return s.source
		}
	}
	for _, s := range candidates {
		if products.matchesPackage(s.packages) {
			return s.source
		}
	}
	return nil
}

type findingProducts struct {
	image, pkg       packageurl.PackageURL
	hasImage, hasPkg bool
}

func productsOfFinding(image, purl string) findingProducts {
	img, ok := imagePURL(image)
	pkg, err := parsePackage(purl)
	return findingProducts{img, pkg, ok, err == nil}
}

func (f *findingProducts) matchesImage(images []imageProduct) bool {
	if !f.hasImage {
		return false
	}
	for i := range images {
		product := &images[i]
		if matchImage(&product.purl, &f.image) &&
			(len(product.subcomponents) == 0 || f.matchesPackage(product.subcomponents)) {
			return true
		}
	}
	return false
}

func (f *findingProducts) matchesPackage(packages []packageurl.PackageURL) bool {
	return f.hasPkg && matchAny(packages, &f.pkg)
}

// candidates returns the statements whose vulnerability
// matches the finding, in the order of the spec.
func (m *Matcher) candidates(finding *scanner.Finding) []*statement {
	var candidates []*statement
	for i := range m.statements {
		if matchVulnerability(&m.statements[i].source.Vulnerability, finding) {
			candidates = append(candidates, &m.statements[i])
		}
	}
	return candidates
}

// matchVulnerability says whether the vulnerability of a statement is the
// one of a finding: the name of the statement is the ID or one of the aliases
// of the finding, or one of the aliases of the statement is the ID of the
// finding. The comparison is exact, and an empty ID never matches.
//
// An alias of the statement is not compared with the aliases of the finding.
// Neither of the two is the ID that anyone chose to name the vulnerability,
// and one advisory can be the alias of several: a statement about CVE-A with
// the alias RHSA-X must not reach a finding of CVE-B with the alias RHSA-X.
func matchVulnerability(vulnerability *fluxcdv1.VEXVulnerability, finding *scanner.Finding) bool {
	if vulnerability.Name != "" &&
		(vulnerability.Name == finding.ID || slices.Contains(finding.Aliases, vulnerability.Name)) {
		return true
	}
	return finding.ID != "" && slices.Contains(vulnerability.Aliases, finding.ID)
}

// suppresses says whether a statement with the given status suppresses
// the findings it matches.
func suppresses(status fluxcdv1.VEXStatus) bool {
	return status == fluxcdv1.VEXStatusNotAffected || status == fluxcdv1.VEXStatusFixed
}

// parseProducts parses the package URLs of the products of a statement and
// returns the images and the packages apart. For each one that fails it
// returns an error that starts with the path of the field in the statement.
func parseProducts(products []fluxcdv1.VEXProduct) ([]imageProduct, []packageurl.PackageURL, []error) {
	var (
		images   []imageProduct
		packages []packageurl.PackageURL
		errs     []error
	)
	for i := range products {
		var subcomponents []packageurl.PackageURL
		for j := range products[i].Subcomponents {
			subcomponent, err := parsePURL(products[i].Subcomponents[j].ID)
			if err != nil {
				errs = append(errs, fmt.Errorf("products[%d].subcomponents[%d].@id: %w", i, j, err))
				continue
			}
			subcomponents = append(subcomponents, subcomponent)
		}

		product, err := parsePURL(products[i].ID)
		if err != nil {
			errs = append(errs, fmt.Errorf("products[%d].@id: %w", i, err))
			continue
		}

		// A package with subcomponents is left out on purpose: a finding is about
		// one package of an image and does not say what that package is part of.
		if product.Type == packageurl.TypeOCI {
			images = append(images, imageProduct{purl: product, subcomponents: subcomponents})
		} else if len(products[i].Subcomponents) == 0 {
			packages = append(packages, product)
		}
	}
	return images, packages, errs
}
