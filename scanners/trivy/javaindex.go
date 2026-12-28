// Copyright 2026 Stefan Prodan.
// SPDX-License-Identifier: AGPL-3.0

package main

import (
	"context"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"time"

	javaindex "github.com/aquasecurity/trivy-java-db/pkg/db"
	javatypes "github.com/aquasecurity/trivy-java-db/pkg/types"

	"github.com/controlplaneio-fluxcd/flux-scanner/internal/scanner"
)

const (
	// javaIndexFile is the name of the SQLite file of the index of Java
	// archives, as trivy-java-db names it.
	javaIndexFile = "trivy-java.db"

	// sqliteDriver is the name of the pure Go SQLite driver, which
	// trivy-java-db links in.
	sqliteDriver = "sqlite"

	// maxJavaField is the size limit of a group, a name and a version of
	// the index, in bytes. The longest of the index that Trivy publishes
	// have 203, 102 and 145 bytes. A row with a longer one is no answer,
	// and it is not read to learn that: an index can hold a value of
	// hundreds of megabytes, which a lookup would load into the scanner
	// and send on.
	maxJavaField = 512

	// maxJavaGroupRows is the number of rows that the question for the
	// group of an archive counts, at most. The name with the most rows
	// in the index that Trivy publishes has 23,700.
	maxJavaGroupRows = 100_000
)

// The questions of the index of Java archives, as SQL. They are the
// statements of trivy-java-db (pkg/db/db.go), which has two tables:
//
//	artifacts(id, group_id, artifact_id)
//	indices(artifact_id, version, sha1, archive_type)
//
// trivy-java-db's own functions are not used: they take no context, so a
// lookup would go on after its request has ended, and the one that
// returns several rows drops the error that ends them early. The
// statements are run here with the context of the request, and
// TestLookupJava_AsTrivy compares the answers with the ones of
// trivy-java-db and of Trivy's client (pkg/javadb) at every upgrade.
//
// A build of the index is a file that a mirror serves, so a statement
// reads no value of it whose size it has not asked for first: SQLite
// answers octet_length from the header of a row, without loading the
// value. A row with a value over maxJavaField is left out.
const (
	// javaBySHA1 asks which archive a file with a digest is. The
	// parameters are the digest and maxJavaField.
	javaBySHA1 = `
		SELECT a.group_id, a.artifact_id, i.version
		FROM indices i
		JOIN artifacts a ON a.id = i.artifact_id
		WHERE i.sha1 = ?1
		  AND octet_length(a.group_id) <= ?2
		  AND octet_length(a.artifact_id) <= ?2
		  AND octet_length(i.version) <= ?2
		LIMIT 1`

	// javaByName asks whether an archive of a group and a name is known.
	// It reads no value: the answer is the group and the name of the
	// question, which the row has when it matches.
	javaByName = `
		SELECT 1
		FROM indices i
		JOIN artifacts a ON a.id = i.artifact_id
		WHERE a.group_id = ?1 AND a.artifact_id = ?2
		LIMIT 1`

	// javaGroupByVersion asks which group publishes an archive of a name
	// at a version. Several groups can publish an archive of one name,
	// such as javax.servlet:jstl and jstl:jstl. The innermost statement
	// is trivy-java-db's: one row per version of every archive of that
	// name that has the version asked for. Trivy's client counts the
	// rows of each group and takes the group with the most, and any of
	// them when two have as many: here the rows are counted by SQLite,
	// and it is the first of them in the alphabet. The parameters are
	// the name, the version, the type of the archive, maxJavaField and
	// maxJavaGroupRows, the number of rows that are counted at most.
	javaGroupByVersion = `
		SELECT group_id
		FROM (SELECT f_id.group_id AS group_id
		      FROM indices i
		      JOIN (SELECT a.id, a.group_id
		            FROM indices i
		            JOIN artifacts a ON a.id = i.artifact_id
		            WHERE a.artifact_id = ?1 AND i.version = ?2 AND i.archive_type = ?3
		              AND octet_length(a.group_id) <= ?4) f_id ON f_id.id = i.artifact_id
		      LIMIT ?5)
		GROUP BY group_id
		ORDER BY COUNT(*) DESC, group_id
		LIMIT 1`

	// javaLongArtifact and javaLongIndex ask for a row with a value over
	// maxJavaField, in each of the two tables.
	javaLongArtifact = `
		SELECT 1 FROM artifacts
		WHERE octet_length(group_id) > ?1 OR octet_length(artifact_id) > ?1
		LIMIT 1`
	javaLongIndex = `
		SELECT 1 FROM indices
		WHERE octet_length(version) > ?1
		LIMIT 1`
)

// openJavaIndex opens the build of the index of Java archives in dir. The
// index is a SQLite file, read through database/sql and the pure Go
// driver: every call gets a handle of its own, which has nothing to do
// with the one handle of trivy-db, and two handles read one file at the
// same time. The file is opened for reading and as a file that nothing
// changes, which a build is: SQLite then takes no lock and writes no file
// next to it. The caller closes the handle.
func openJavaIndex(dir string) (*sql.DB, error) {
	path, err := filepath.Abs(filepath.Join(dir, javaIndexFile))
	if err != nil {
		return nil, err
	}
	// SQLite would report a file that is missing at the first statement.
	if _, err := os.Stat(path); err != nil {
		return nil, fmt.Errorf("the index of Java archives is missing: %w", err)
	}
	source := url.URL{Scheme: "file", Path: path, RawQuery: "mode=ro&immutable=1"}
	index, err := sql.Open(sqliteDriver, source.String())
	if err != nil {
		return nil, fmt.Errorf("failed to open the index of Java archives: %w", err)
	}
	return index, nil
}

// LookupJava answers the queries from the build of the index of Java
// archives in indexDir, one answer per query in the same order. It opens
// the index for the call and closes it again, so it holds nothing open of
// a build, and calls can run at the same time, also on two builds. A
// statement ends when ctx does.
//
// The three forms of a query are the three questions of Trivy's parser of
// Java archives, answered as Trivy's own client of the index answers
// them (pkg/javadb).
func (e *Engine) LookupJava(ctx context.Context, indexDir string, queries []scanner.JavaQuery) (_ []scanner.JavaAnswer, err error) {
	index, err := openJavaIndex(indexDir)
	if err != nil {
		return nil, err
	}
	defer func() { err = errors.Join(err, index.Close()) }()

	answers := make([]scanner.JavaAnswer, len(queries))
	for i, query := range queries {
		if answers[i], err = lookupJava(ctx, index, query); err != nil {
			if ctx.Err() != nil {
				return nil, context.Cause(ctx)
			}
			return nil, fmt.Errorf("query %d: %w", i, err)
		}
	}
	return answers, nil
}

// lookupJava answers one query in the form it has. Each form reads one
// row, and the handle of the row is closed when it is read, with or
// without an error. No value of an answer is over maxJavaField: a query
// with a longer one has no answer, as no row with one is an answer.
func lookupJava(ctx context.Context, index *sql.DB, query scanner.JavaQuery) (scanner.JavaAnswer, error) {
	answer := scanner.JavaAnswer{Found: true}
	if max(len(query.GroupID), len(query.ArtifactID), len(query.Version)) > maxJavaField {
		return scanner.JavaAnswer{}, nil
	}
	var err error
	switch {
	case query.SHA1 != "":
		// The digest is stored as bytes.
		digest, decodeErr := hex.DecodeString(query.SHA1)
		if decodeErr != nil {
			return scanner.JavaAnswer{}, fmt.Errorf("the digest of the archive is not hex: %w", decodeErr)
		}
		err = index.QueryRowContext(ctx, javaBySHA1, digest, maxJavaField).
			Scan(&answer.GroupID, &answer.ArtifactID, &answer.Version)

	case query.GroupID != "" && query.ArtifactID != "":
		var one int
		answer.GroupID, answer.ArtifactID = query.GroupID, query.ArtifactID
		err = index.QueryRowContext(ctx, javaByName, query.GroupID, query.ArtifactID).Scan(&one)

	case query.ArtifactID != "" && query.Version != "":
		answer.ArtifactID, answer.Version = query.ArtifactID, query.Version
		err = index.QueryRowContext(ctx, javaGroupByVersion,
			query.ArtifactID, query.Version, string(javatypes.JarType), maxJavaField, maxJavaGroupRows).
			Scan(&answer.GroupID)

	default:
		return scanner.JavaAnswer{}, fmt.Errorf("the query %+v has none of the three forms", query)
	}
	if errors.Is(err, sql.ErrNoRows) {
		return scanner.JavaAnswer{}, nil
	}
	if err != nil {
		return scanner.JavaAnswer{}, fmt.Errorf("failed to read the index of Java archives: %w", err)
	}
	return answer, nil
}

// checkJavaIndex opens the build of the index of Java archives in dir,
// reads from its two tables, and returns the time the publisher built it.
// A table without a row fails the check: an index that answers "not
// found" to everything gives SBOMs that lack the archives it should
// name. So does a row with a group, a name or a version over
// maxJavaField, which no index of Trivy has: the check reads the size of
// those of every row, which takes under a second for the index of 1.6 GB
// that Trivy publishes. It runs in the process of the scanner: a damaged
// SQLite file gives an error, and the handle is closed again.
func checkJavaIndex(ctx context.Context, dir string) (_ time.Time, err error) {
	metadata := javaindex.NewMetadata(dir)
	meta, err := metadata.Get()
	if err != nil {
		return time.Time{}, fmt.Errorf("the index of Java archives in %s has no metadata: %w", dir, err)
	}
	if meta.Version != javaindex.SchemaVersion {
		return time.Time{}, fmt.Errorf("the index of Java archives in %s has schema version %d and this program reads %d",
			dir, meta.Version, javaindex.SchemaVersion)
	}
	if meta.UpdatedAt.IsZero() {
		return time.Time{}, fmt.Errorf("the metadata of the index of Java archives in %s has no build time", dir)
	}

	index, err := openJavaIndex(dir)
	if err != nil {
		return time.Time{}, err
	}
	defer func() { err = errors.Join(err, index.Close()) }()
	for _, table := range []string{"artifacts", "indices"} {
		var one int
		err := index.QueryRowContext(ctx, "SELECT 1 FROM "+table+" LIMIT 1").Scan(&one)
		if errors.Is(err, sql.ErrNoRows) {
			return time.Time{}, fmt.Errorf("the index of Java archives has no row in its table %s", table)
		}
		if err != nil {
			if ctx.Err() != nil {
				return time.Time{}, context.Cause(ctx)
			}
			return time.Time{}, fmt.Errorf("failed to read the index of Java archives: %w", err)
		}
	}
	for table, statement := range map[string]string{"artifacts": javaLongArtifact, "indices": javaLongIndex} {
		var one int
		err := index.QueryRowContext(ctx, statement, maxJavaField).Scan(&one)
		switch {
		case errors.Is(err, sql.ErrNoRows):
		case err == nil:
			return time.Time{}, fmt.Errorf("the index of Java archives has a row in its table %s with a value of more than %d bytes",
				table, maxJavaField)
		case ctx.Err() != nil:
			return time.Time{}, context.Cause(ctx)
		default:
			return time.Time{}, fmt.Errorf("failed to read the index of Java archives: %w", err)
		}
	}
	// A lookup by digest joins the two tables over their indexes.
	if _, err := lookupJava(ctx, index, scanner.JavaQuery{SHA1: "0000000000000000000000000000000000000000"}); err != nil {
		return time.Time{}, err
	}
	return meta.UpdatedAt, nil
}
