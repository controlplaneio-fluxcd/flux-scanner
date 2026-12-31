// Copyright 2026 Stefan Prodan.
// SPDX-License-Identifier: AGPL-3.0

package scanner

import (
	"cmp"
	"strings"

	gocvss20 "github.com/pandatix/go-cvss/20"
	gocvss30 "github.com/pandatix/go-cvss/30"
	gocvss31 "github.com/pandatix/go-cvss/31"
	gocvss40 "github.com/pandatix/go-cvss/40"
)

// CVSSCandidate is a source's vector for a vulnerability. NVD marks NVD's own assessment.
type CVSSCandidate struct {
	Vector string
	NVD    bool
}

type cvssVector struct {
	vector  string
	version int
	score   float64
}

// parseCVSS checks the full vector and scores only its base metrics.
// An invalid vector gives the zero value.
func parseCVSS(vector string) cvssVector {
	if len(vector) > 256 {
		return cvssVector{}
	}
	vector = strings.TrimSuffix(vector, "/")
	switch {
	case strings.HasPrefix(vector, "CVSS:4.0/"):
		v, err := gocvss40.ParseVector(vector)
		if err != nil {
			return cvssVector{}
		}
		// In 4.0 the base metrics have fixed order and single-letter values.
		// Score includes optional metrics, so give it only the base prefix.
		baseEnd := strings.Index(vector, "/SA:") + len("/SA:H")
		if baseEnd < len(vector) {
			v, err = gocvss40.ParseVector(vector[:baseEnd])
			if err != nil {
				return cvssVector{}
			}
		}
		return cvssVector{vector, 40, v.Score()}
	case strings.HasPrefix(vector, "CVSS:3.1/"):
		if v, err := gocvss31.ParseVector(vector); err == nil {
			return cvssVector{vector, 31, v.BaseScore()}
		}
	case strings.HasPrefix(vector, "CVSS:3.0/"):
		if v, err := gocvss30.ParseVector(vector); err == nil {
			return cvssVector{vector, 30, v.BaseScore()}
		}
	case strings.HasPrefix(vector, "AV:"):
		if v, err := gocvss20.ParseVector(vector); err == nil {
			// The 2.0 formula can return negative zero for a vector with no impact.
			return cvssVector{vector, 20, max(0.0, v.BaseScore())}
		}
	}
	return cvssVector{}
}

// selectCVSS prefers NVD's own assessments, then the newest version, highest
// base score and smallest vector. It returns an empty pair if none parses.
func selectCVSS(candidates []CVSSCandidate) (string, *float64) {
	var best cvssVector
	var bestNVD bool
	for _, c := range candidates {
		if bestNVD && !c.NVD {
			continue
		}
		v := parseCVSS(c.Vector)
		if v.vector == "" {
			continue
		}
		if c.NVD != bestNVD || cmp.Or(
			cmp.Compare(v.version, best.version),
			cmp.Compare(v.score, best.score),
			strings.Compare(best.vector, v.vector),
		) > 0 {
			best, bestNVD = v, c.NVD
		}
	}
	if best.vector == "" {
		return "", nil
	}
	return best.vector, new(best.score)
}
