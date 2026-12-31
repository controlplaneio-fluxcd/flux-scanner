// Copyright 2026 Stefan Prodan.
// SPDX-License-Identifier: AGPL-3.0

package scanner

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	. "github.com/onsi/gomega"

	fluxcdv1 "github.com/controlplaneio-fluxcd/flux-scanner/api/v1"
)

const testDigest = "sha256:1789cb9924bd0f2b8f1a4c8f4c1e3c1f6e0d6a3a4c1a2b3c4d5e6f708192a3b4"

func TestVulnerabilityList_DescriptionLimit(t *testing.T) {
	prefix := strings.Repeat("a", 3998) + "界"
	for _, tt := range []struct{ name, text, want string }{
		{"4000 characters", prefix + "🙂", prefix + "🙂"},
		{"4001 characters", strings.Repeat("a", 4001), strings.Repeat("a", 3999) + "…"},
		{"multi-byte characters at the cut", prefix + "🙂b", prefix + "…"},
		{"invalid UTF-8 at the cut", prefix + "\xff界", prefix + "…"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			list := VulnerabilityList(map[string]Vulnerability{"ID": {ID: "ID", Description: tt.text}}, nil)
			NewWithT(t).Expect(list).To(Equal([]Vulnerability{{ID: "ID", Description: tt.want}}))
		})
	}
}

func TestParsePlatform(t *testing.T) {
	tests := []struct {
		in      string
		want    Platform
		wantErr string
	}{
		{in: "linux/arm64", want: Platform{OS: "linux", Arch: "arm64"}},
		{in: "linux/amd64", want: Platform{OS: "linux", Arch: "amd64"}},
		{in: "windows/amd64", want: Platform{OS: "windows", Arch: "amd64"}},
		{in: "linux/x86_64", want: Platform{OS: "linux", Arch: "x86_64"}},
		{in: "", wantErr: `platform "" is not written as os/arch`},
		{in: "linux", wantErr: `platform "linux" is not written as os/arch`},
		{in: "/arm64", wantErr: `operating system "" is not valid`},
		{in: "linux/", wantErr: `architecture "" is not valid`},
		{in: "Linux/arm64", wantErr: `operating system "Linux" is not valid`},
		{in: "linux/arm/v7", wantErr: `architecture "arm/v7" is not valid`},
		{in: "linux/arm-v7", wantErr: `architecture "arm-v7" is not valid`},
		{in: "linux/arm64.r1", wantErr: `architecture "arm64.r1" is not valid`},
		{in: "../linux", wantErr: `operating system ".." is not valid`},
		{in: "linux/" + strings.Repeat("a", 33), wantErr: "is not valid"},
	}

	for _, tt := range tests {
		t.Run(tt.in, func(t *testing.T) {
			g := NewWithT(t)
			got, err := ParsePlatform(tt.in)
			if tt.wantErr != "" {
				g.Expect(err).To(MatchError(ContainSubstring(tt.wantErr)))
				g.Expect(got).To(Equal(Platform{}))
				return
			}
			g.Expect(err).ToNot(HaveOccurred())
			g.Expect(got).To(Equal(tt.want))
			g.Expect(got.String()).To(Equal(tt.in))
		})
	}
}

func TestImageKey_Validate(t *testing.T) {
	linuxArm64 := Platform{OS: "linux", Arch: "arm64"}
	tests := []struct {
		name    string
		key     ImageKey
		wantErr string
	}{
		{name: "sha256", key: ImageKey{Digest: testDigest, Platform: linuxArm64}},
		{name: "sha512", key: ImageKey{Digest: "sha512:" + strings.Repeat("0f", 64), Platform: linuxArm64}},
		{name: "no digest", key: ImageKey{Platform: linuxArm64}, wantErr: "digest is not a sha256 or sha512 digest"},
		{name: "a tag", key: ImageKey{Digest: "latest", Platform: linuxArm64}, wantErr: "digest is not"},
		{name: "no algorithm", key: ImageKey{Digest: testDigest[7:], Platform: linuxArm64}, wantErr: "digest is not"},
		{name: "another algorithm", key: ImageKey{Digest: "md5:" + strings.Repeat("0", 32), Platform: linuxArm64}, wantErr: "digest is not"},
		{name: "upper case", key: ImageKey{Digest: strings.ToUpper(testDigest), Platform: linuxArm64}, wantErr: "digest is not"},
		{name: "short", key: ImageKey{Digest: testDigest[:70], Platform: linuxArm64}, wantErr: "digest is not"},
		{name: "long", key: ImageKey{Digest: testDigest + "00", Platform: linuxArm64}, wantErr: "digest is not"},
		{name: "sha256 with the length of sha512", key: ImageKey{Digest: "sha256:" + strings.Repeat("0", 128), Platform: linuxArm64}, wantErr: "digest is not"},
		{name: "a path", key: ImageKey{Digest: "sha256:../../../../etc/passwd", Platform: linuxArm64}, wantErr: "digest is not"},
		{name: "a new line", key: ImageKey{Digest: testDigest + "\n", Platform: linuxArm64}, wantErr: "digest is not"},
		{name: "no platform", key: ImageKey{Digest: testDigest}, wantErr: `operating system "" is not valid`},
		{name: "no architecture", key: ImageKey{Digest: testDigest, Platform: Platform{OS: "linux"}}, wantErr: `architecture "" is not valid`},
		{name: "a path as the architecture", key: ImageKey{Digest: testDigest, Platform: Platform{OS: "linux", Arch: "../arm64"}}, wantErr: "is not valid"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			g := NewWithT(t)
			err := tt.key.Validate()
			if tt.wantErr != "" {
				g.Expect(err).To(MatchError(ContainSubstring(tt.wantErr)))
				return
			}
			g.Expect(err).ToNot(HaveOccurred())
			g.Expect(ValidateDigest(tt.key.Digest)).To(Succeed())
			g.Expect(tt.key.String()).To(Equal(tt.key.Digest + "/linux/arm64"))
		})
	}
}

// The bodies of the API are a contract between two containers that are
// upgraded together, and between a Job and a controller that are not.
func TestAPI_JSON(t *testing.T) {
	built := time.Date(2026, 12, 27, 6, 0, 0, 0, time.UTC)
	tests := []struct {
		name  string
		value any
		want  string
	}{
		{
			name:  "image key",
			value: ImageKey{Digest: testDigest, Platform: Platform{OS: "linux", Arch: "arm64"}},
			want:  `{"digest":"` + testDigest + `","os":"linux","arch":"arm64"}`,
		},
		{
			name: "scan result",
			value: ScanResult{
				Engine:        "grype",
				EngineVersion: "0.115.0",
				SBOMRevision:  2,
				ScanRevision:  1,
				Database:      "20261227T060000Z",
				Findings: []Finding{{
					ID:       "CVE-2026-0001",
					Severity: fluxcdv1.SeverityHigh,
					State:    FixStateFixed,
					Package:  "openssl",
					Version:  "3.5.0",
					Fix:      []string{"3.5.1"},
					PURL:     "pkg:deb/debian/openssl@3.5.0",
					Type:     "deb",
					Location: "/var/lib/dpkg/status",
				}},
				Vulnerabilities: []Vulnerability{{ID: "CVE-2026-0001", Description: "A test advisory", URL: "https://example.org/1"}},
			},
			want: `{"engine":"grype","engineVersion":"0.115.0","sbomRevision":2,"scanRevision":1,"database":"20261227T060000Z",` +
				`"findings":[{"id":"CVE-2026-0001","severity":"high","state":"fixed","package":"openssl",` +
				`"version":"3.5.0","fix":["3.5.1"],"purl":"pkg:deb/debian/openssl@3.5.0","type":"deb","location":"/var/lib/dpkg/status"}],` +
				`"vulnerabilities":[{"id":"CVE-2026-0001","description":"A test advisory","url":"https://example.org/1"}]}`,
		},
		{
			name:  "zero base score",
			value: Vulnerability{ID: "CVE-1", CVSS: new(0.0), CVSSVector: "AV:N/AC:L/Au:N/C:N/I:N/A:N"},
			want:  `{"id":"CVE-1","cvss":0,"cvssVector":"AV:N/AC:L/Au:N/C:N/I:N/A:N"}`,
		},
		{
			name: "scan result of an image of a distribution without advisories",
			value: ScanResult{
				Engine:        "trivy",
				EngineVersion: "0.77.0",
				SBOMRevision:  2,
				ScanRevision:  2,
				Database:      "sha256-1789cb99",
				Findings: []Finding{{
					ID:       EndOfLifeID,
					Severity: fluxcdv1.SeverityCritical,
					State:    FixStateWontFix,
					Package:  "debian",
					Version:  "9.13",
				}},
				UnsupportedOS: "gentoo 2.17",
			},
			want: `{"engine":"trivy","engineVersion":"0.77.0","sbomRevision":2,"scanRevision":2,"database":"sha256-1789cb99",` +
				`"findings":[{"id":"END-OF-LIFE","severity":"critical","state":"wont-fix","package":"debian",` +
				`"version":"9.13"}],"unsupportedOS":"gentoo 2.17"}`,
		},
		{
			name:  "status before the first download",
			value: Status{Engine: "trivy", EngineVersion: "0.71.0", SBOMRevision: 1, ScanRevision: 2, JavaIndex: &DatabaseStatus{}},
			want: `{"engine":"trivy","engineVersion":"0.71.0","sbomRevision":1,"scanRevision":2,"knownExploited":false,"configured":false,"configDigest":"","ready":false,` +
				`"database":{"downloaded":false},"javaIndex":{"downloaded":false},` +
				`"volume":{"capacityBytes":0,"availableBytes":0,"full":false}}`,
		},
		{
			name: "status of a scanner that is ready",
			value: Status{
				Engine:         "grype",
				EngineVersion:  "0.115.0",
				SBOMRevision:   2,
				ScanRevision:   1,
				KnownExploited: true,
				Configured:     true,
				ConfigDigest:   "applied",
				Ready:          true,
				Database:       DatabaseStatus{Downloaded: true, Build: "20261227T060000Z", Built: &built, AgeSeconds: 7200},
				Volume:         VolumeStatus{CapacityBytes: 32 << 30, AvailableBytes: 20 << 30},
			},
			want: `{"engine":"grype","engineVersion":"0.115.0","sbomRevision":2,"scanRevision":1,"knownExploited":true,"configured":true,"configDigest":"applied","ready":true,` +
				`"database":{"downloaded":true,"build":"20261227T060000Z","built":"2026-12-27T06:00:00Z","ageSeconds":7200},` +
				`"volume":{"capacityBytes":34359738368,"availableBytes":21474836480,"full":false}}`,
		},
		{
			name:  "database that is too old",
			value: DatabaseStatus{Downloaded: true, Build: "db-1", Built: &built, AgeSeconds: 518400, TooOld: true, Error: "connection refused"},
			want:  `{"downloaded":true,"build":"db-1","built":"2026-12-27T06:00:00Z","ageSeconds":518400,"tooOld":true,"error":"connection refused"}`,
		},
		{
			name: "java lookup",
			value: JavaLookup{Queries: []JavaQuery{
				{SHA1: "da39a3ee5e6b4b0d3255bfef95601890afd80709"},
				{ArtifactID: "jackson-databind", Version: "2.21.0"},
				{GroupID: "com.fasterxml.jackson.core", ArtifactID: "jackson-databind"},
			}},
			want: `{"queries":[{"sha1":"da39a3ee5e6b4b0d3255bfef95601890afd80709"},` +
				`{"artifactID":"jackson-databind","version":"2.21.0"},` +
				`{"groupID":"com.fasterxml.jackson.core","artifactID":"jackson-databind"}]}`,
		},
		{
			name: "java answers",
			value: JavaAnswers{Answers: []JavaAnswer{
				{},
				{Found: true, GroupID: "com.fasterxml.jackson.core", ArtifactID: "jackson-databind", Version: "2.21.0"},
			}},
			want: `{"answers":[{"found":false},` +
				`{"found":true,"groupID":"com.fasterxml.jackson.core","artifactID":"jackson-databind","version":"2.21.0"}]}`,
		},
		{
			name:  "images in use",
			value: ImagesInUse{Images: []ImageKey{{Digest: testDigest, OS: "linux", Arch: "amd64"}}},
			want:  `{"images":[{"digest":"` + testDigest + `","os":"linux","arch":"amd64"}]}`,
		},
		{name: "retention", value: Retention{Removed: 3}, want: `{"removed":3}`},
		{
			name:  "error",
			value: APIError{Reason: ReasonSBOMNotFound, Message: "the scanner has no SBOM of the image"},
			want:  `{"reason":"SBOMNotFound","message":"the scanner has no SBOM of the image"}`,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			g := NewWithT(t)
			got, err := json.Marshal(tt.value)
			g.Expect(err).ToNot(HaveOccurred())
			g.Expect(string(got)).To(Equal(tt.want))
		})
	}
}

func TestExitCode_Reason(t *testing.T) {
	g := NewWithT(t)
	codes := [256]struct {
		code   ExitCode
		reason string
	}{
		0:  {ExitOK, "Uploaded"},
		10: {ExitUsage, "Usage"},
		18: {ExitSBOMFailed, "SBOMFailed"},
		19: {ExitJavaLookupFailed, "JavaLookupFailed"},
		20: {ExitUploadRefused, "UploadRefused"},
		21: {ExitUploadFailed, "UploadFailed"},
		22: {ExitDeadlineExceeded, "DeadlineExceeded"},
		23: {ExitTerminated, "Terminated"},
		24: {ExitInternal, "Internal"},
		25: {ExitImageNotMounted, "ImageNotMounted"},
		26: {ExitImageNotReadable, "ImageNotReadable"},
	}
	for number, tt := range codes {
		if tt.reason == "" {
			g.Expect(ExitCode(number).Reason()).To(Equal("Unknown"), "code %d", number)
			continue
		}
		g.Expect(tt.code).To(Equal(ExitCode(number)), tt.reason)
		g.Expect(tt.code.Reason()).To(Equal(tt.reason))
	}

	message, err := json.Marshal(TerminationMessage{
		Code:    ExitImageNotMounted,
		Reason:  ExitImageNotMounted.Reason(),
		Message: "the image directory is missing",
	})
	g.Expect(err).ToNot(HaveOccurred())
	g.Expect(string(message)).To(Equal(`{"code":25,"reason":"ImageNotMounted","message":"the image directory is missing"}`))
}
