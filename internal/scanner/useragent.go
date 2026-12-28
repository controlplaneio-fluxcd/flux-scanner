// Copyright 2026 Stefan Prodan.
// SPDX-License-Identifier: AGPL-3.0

package scanner

// UserAgent is what the programs call themselves in the User-Agent header
// of their requests to registries and to the servers of the vulnerability
// databases, with their version after it: see UserAgentFor.
//
// Some registries refuse a User-Agent that contains "x-scanner".
const UserAgent = "fluxcd-scanner"

// UserAgentFor returns the User-Agent of a program at a version, such as
// fluxcd-scanner/1.2.3. Without a version it is the name alone.
func UserAgentFor(version string) string {
	if version == "" {
		return UserAgent
	}
	return UserAgent + "/" + version
}
