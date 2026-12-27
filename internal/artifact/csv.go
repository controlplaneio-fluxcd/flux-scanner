// Copyright 2026 Stefan Prodan.
// SPDX-License-Identifier: AGPL-3.0

package artifact

import (
	"encoding/csv"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

// table is one CSV file of the artifact.
type table struct {
	// name is the path of the file in the archive, with forward slashes.
	name string

	// header is the first line of the file.
	header []string

	// rows holds the other lines, in their order.
	rows [][]string
}

// writeTables writes the files into dir, which has to be empty or absent.
// The files are opened through an os.Root, which refuses a path that
// leaves the directory, and are never written over an existing file.
func writeTables(dir string, tables []table) error {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("failed to create the artifact directory: %w", err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return fmt.Errorf("failed to read the artifact directory: %w", err)
	}
	if len(entries) > 0 {
		return fmt.Errorf("artifact directory %s is not empty", dir)
	}

	root, err := os.OpenRoot(dir)
	if err != nil {
		return fmt.Errorf("failed to open the artifact directory: %w", err)
	}
	defer root.Close()

	for _, t := range tables {
		if err := writeTable(root, t); err != nil {
			return fmt.Errorf("failed to write %s: %w", t.name, err)
		}
	}
	return nil
}

// writeTable writes one file, with the directories above it.
func writeTable(root *os.Root, t table) error {
	name := filepath.FromSlash(t.name)
	if dir := filepath.Dir(name); dir != "." {
		if err := root.MkdirAll(dir, 0o755); err != nil {
			return err
		}
	}

	f, err := root.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if err != nil {
		return err
	}
	err = csv.NewWriter(f).WriteAll(slices.Concat([][]string{t.header}, t.rows))
	return errors.Join(err, f.Close())
}

// cleanCell makes a text fit one cell: a line break becomes a space, and so
// does any other control character, and the spaces around the text are
// removed. Bytes that are not UTF-8 become the Unicode replacement character.
// No cell starts with a space then, so a cell is quoted only when it holds
// a comma or a quote.
func cleanCell(s string) string {
	s = strings.ToValidUTF8(s, string(utf8.RuneError))
	s = strings.ReplaceAll(s, "\r\n", " ")
	s = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || r == '\u2028' || r == '\u2029' {
			return ' '
		}
		return r
	}, s)
	return strings.TrimSpace(s)
}

// cutText cuts a text to at most n characters, between two characters
// and never inside one. A space left at the end by the cut is removed.
func cutText(s string, n int) string {
	count := 0
	for i := range s {
		if count == n {
			return strings.TrimRightFunc(s[:i], unicode.IsSpace)
		}
		count++
	}
	return s
}

// listSeparator separates the entries of a list inside one cell.
const listSeparator = ";"

// joinList writes a list inside one cell: the entries in byte order,
// each one once, separated by a semicolon. Empty entries are left out.
func joinList(entries []string) string {
	list := make([]string, 0, len(entries))
	for _, entry := range entries {
		if entry = listEntry(entry); entry != "" {
			list = append(list, entry)
		}
	}
	slices.Sort(list)
	return strings.Join(slices.Compact(list), listSeparator)
}

// listEntry returns a text as an entry of a list. A semicolon in it becomes
// a space, so that an entry can never be read as two.
func listEntry(s string) string {
	return cleanCell(strings.ReplaceAll(s, listSeparator, " "))
}
