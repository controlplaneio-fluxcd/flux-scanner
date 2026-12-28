// Copyright 2026 Stefan Prodan.
// SPDX-License-Identifier: AGPL-3.0

package scanner

import (
	"context"
	"testing"

	. "github.com/onsi/gomega"
)

func TestImageKeyFrom(t *testing.T) {
	key := ImageKey{Digest: testDigest, Platform: Platform{OS: "linux", Arch: "arm64"}}
	type other struct{}
	tests := []struct {
		name  string
		ctx   context.Context
		want  ImageKey
		found bool
	}{
		{name: "the context of a scan", ctx: WithImageKey(context.Background(), key), want: key, found: true},
		{
			name:  "a context made from the one of a scan",
			ctx:   context.WithValue(WithImageKey(context.Background(), key), other{}, "value"),
			want:  key,
			found: true,
		},
		{name: "a context that names no image", ctx: context.Background()},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			g := NewWithT(t)
			got, found := ImageKeyFrom(tt.ctx)
			g.Expect(found).To(Equal(tt.found))
			g.Expect(got).To(Equal(tt.want))
		})
	}
}
