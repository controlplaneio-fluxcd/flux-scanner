// Copyright 2026 Stefan Prodan.
// SPDX-License-Identifier: AGPL-3.0

package main

// The pure Go SQLite driver is registered under the name "sqlite", as
// the trivy program does in its main package. Trivy's library does not
// register it: the reader of the RPM database and trivy-java-db only open
// a database of that name. Without the driver the SBOM of an RPM image
// has no packages, with no error from Trivy, and no lookup in the index
// of Java archives works.
import _ "modernc.org/sqlite"
