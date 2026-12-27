// Copyright 2026 Stefan Prodan.
// SPDX-License-Identifier: AGPL-3.0

package artifact

import (
	"strings"
	"testing"

	. "github.com/onsi/gomega"
)

func Test_cleanCell(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want string
	}{
		{name: "nothing to clean", in: "Deployment/cache", want: "Deployment/cache"},
		{name: "empty", in: "", want: ""},
		{name: "a line feed", in: "one\ntwo", want: "one two"},
		{name: "a carriage return and a line feed", in: "one\r\ntwo", want: "one two"},
		{name: "a carriage return", in: "one\rtwo", want: "one two"},
		{name: "two line breaks", in: "one\n\ntwo", want: "one  two"},
		{name: "a line break at the end", in: "one\n", want: "one"},
		{name: "spaces and line breaks around", in: " \n one\ntwo \r\n", want: "one two"},
		{name: "only spaces", in: " \t\n\u00a0 ", want: ""},
		{name: "a tab", in: "one\ttwo", want: "one two"},
		{name: "a zero byte and an escape", in: "one\x00two\x1b[31m", want: "one two [31m"},
		{name: "the line breaks of Unicode", in: "a\u0085b\u2028c\u2029d\vf\fg", want: "a b c d f g"},
		{name: "spaces inside are kept", in: "one  two", want: "one  two"},
		{name: "commas and quotes are kept", in: `one, "two"`, want: `one, "two"`},
		{name: "letters of other alphabets are kept", in: "naïve 日本語 ✓", want: "naïve 日本語 ✓"},
		{name: "bytes that are not UTF-8", in: "one\xff\xfetwo", want: "one\ufffdtwo"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			g := NewWithT(t)
			g.Expect(cleanCell(tt.in)).To(Equal(tt.want))
		})
	}
}

func Test_cutText(t *testing.T) {
	tests := []struct {
		name string
		in   string
		n    int
		want string
	}{
		{name: "shorter", in: "timeout", n: 10, want: "timeout"},
		{name: "as long", in: "timeout", n: 7, want: "timeout"},
		{name: "longer", in: "timeout", n: 4, want: "time"},
		{name: "empty", in: "", n: 4, want: ""},
		{name: "cut after a space", in: "pull failed", n: 5, want: "pull"},
		{name: "characters of several bytes", in: "日本語のエラー", n: 3, want: "日本語"},
		{name: "an accent is one character", in: "naïve", n: 3, want: "naï"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			g := NewWithT(t)
			g.Expect(cutText(tt.in, tt.n)).To(Equal(tt.want))
		})
	}
}

func Test_errorText(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want string
	}{
		{name: "one line", in: "image has no registry digest", want: "image has no registry digest"},
		{name: "several lines", in: "pull failed:\r\n  unauthorized\n", want: "pull failed:   unauthorized"},
		{name: "no text", in: "\n", want: "unknown error"},
		{
			name: "as long as the limit",
			in:   strings.Repeat("e", MaxErrorLength),
			want: strings.Repeat("e", MaxErrorLength),
		},
		{
			name: "longer than the limit",
			in:   strings.Repeat("e", MaxErrorLength+1),
			want: strings.Repeat("e", MaxErrorLength),
		},
		{
			name: "the limit counts characters, not bytes",
			in:   strings.Repeat("é", MaxErrorLength+10),
			want: strings.Repeat("é", MaxErrorLength),
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			g := NewWithT(t)
			g.Expect(errorText(tt.in)).To(Equal(tt.want))
		})
	}
}

func Test_joinList(t *testing.T) {
	tests := []struct {
		name string
		in   []string
		want string
	}{
		{name: "no entries", in: nil, want: ""},
		{name: "one entry", in: []string{"Deployment/cache"}, want: "Deployment/cache"},
		{
			name: "in byte order, upper case first",
			in:   []string{"StatefulSet/db", "deployment/x", "CronJob/backup", "Deployment/cache"},
			want: "CronJob/backup;Deployment/cache;StatefulSet/db;deployment/x",
		},
		{
			name: "versions are text, not numbers",
			in:   []string{"1.27.5", "1.26.12", "1.3.0"},
			want: "1.26.12;1.27.5;1.3.0",
		},
		{name: "each entry once", in: []string{"b", "a", "b", "a"}, want: "a;b"},
		{name: "empty entries are left out", in: []string{"", "a", " ", "\n"}, want: "a"},
		{name: "spaces around an entry are removed", in: []string{" 1.27.5", "1.26.12 "}, want: "1.26.12;1.27.5"},
		{name: "a line break inside an entry", in: []string{"a\nb"}, want: "a b"},
		{name: "a semicolon inside an entry", in: []string{"A;B", "B"}, want: "A B;B"},
		{name: "entries that differ by a semicolon only", in: []string{"A;B", "A B", "A;;B"}, want: "A  B;A B"},
		{name: "semicolons around an entry", in: []string{";a;", "a"}, want: "a"},
		{name: "an entry of semicolons", in: []string{";;", "a"}, want: "a"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			g := NewWithT(t)
			in := append([]string(nil), tt.in...)
			g.Expect(joinList(tt.in)).To(Equal(tt.want))
			g.Expect(tt.in).To(Equal(in), "the list is not changed")
		})
	}
}
