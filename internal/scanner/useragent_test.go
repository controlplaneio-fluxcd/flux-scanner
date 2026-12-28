// Copyright 2026 Stefan Prodan.
// SPDX-License-Identifier: AGPL-3.0

package scanner

import (
	"testing"

	. "github.com/onsi/gomega"
)

func TestUserAgentFor(t *testing.T) {
	tests := []struct {
		name    string
		version string
		want    string
	}{
		{name: "a release", version: "1.2.3", want: "fluxcd-scanner/1.2.3"},
		{name: "a development build", version: "0.0.0-dev.0", want: "fluxcd-scanner/0.0.0-dev.0"},
		{name: "no version", want: "fluxcd-scanner"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			g := NewWithT(t)
			g.Expect(UserAgentFor(tt.version)).To(Equal(tt.want))
		})
	}
}
