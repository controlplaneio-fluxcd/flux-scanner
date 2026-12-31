// Copyright 2026 Stefan Prodan.
// SPDX-License-Identifier: AGPL-3.0

package artifact

import (
	"cmp"
	"maps"
	"math"
	"slices"
	"strconv"
	"strings"
	"time"

	fluxcdv1 "github.com/controlplaneio-fluxcd/flux-scanner/api/v1"
	"github.com/controlplaneio-fluxcd/flux-scanner/internal/scanner"
)

// The columns of the file of an image, as indexes into findingHeader.
const (
	colSeverity = iota
	colState
	colID
	colAliases
	colPackage
	colVersion
	colFix
	colType
	colEPSS
	colKEV
	colRisk
	colLocation
	colWorkloads
	colPublishedDate
	colFirstSeen
)

// kevMark is the content of the kev column of a known-exploited finding.
const kevMark = "kev"

// findingRow is a finding as a line of the file of an image,
// with its sort keys and the timestamps used in the scan status.
type findingRow struct {
	// cells holds the cells of the line in the order of findingHeader.
	cells []string

	// severity is the rank of the severity, zero for critical.
	severity int

	published *time.Time
	firstSeen time.Time

	// hasRisk says that the risk column is not empty.
	hasRisk bool

	// risk is the risk score as it is written, which is rounded.
	risk float64
}

// decisionRow orders suppressed and accepted rows by their finding, then their full text.
type decisionRow struct {
	finding findingRow
	cells   []string
}

// vulnerabilityRows collects the details of each ID written to the archive.
type vulnerabilityRows struct {
	selected map[string]*vulnerabilityRow
	cvss     map[string]cvssCells
}

type cvssCells struct {
	score  string
	vector string
}

type vulnerabilityRow struct {
	record   scanner.Vulnerability
	aliases  []string
	severity int
}

// addImage takes aliases and the highest severity from selected rows. In index
// order it keeps the first CVSS pair and the first record with the best text rank.
func (rows vulnerabilityRows) addImage(records []scanner.Vulnerability, findings, suppressed, accepted [][]string) {
	byID := make(map[string]scanner.Vulnerability, len(records))
	for _, v := range records {
		id := cleanCell(v.ID)
		// Two different IDs can become the same cell after cleaning.
		if old, ok := byID[id]; !ok || v.ID < old.ID {
			byID[id] = v
		}
	}
	// An image can supply the first vector even if its finding of this ID was filtered out.
	for id, v := range byID {
		if v.CVSS != nil && v.CVSSVector != "" && rows.cvss[id].vector == "" {
			rows.cvss[id] = cvssCells{score: strconv.FormatFloat(*v.CVSS, 'f', 1, 64), vector: v.CVSSVector}
		}
	}
	add := func(cells []string) {
		id := cells[colID]
		if id == "" || id == scanner.EndOfLifeID {
			return
		}
		row := rows.selected[id]
		if row == nil {
			row = &vulnerabilityRow{severity: len(severities)}
			rows.selected[id] = row
		}
		row.severity = min(row.severity, slices.Index(severities, fluxcdv1.Severity(cells[colSeverity])))
		if v := byID[id]; v.TextRank() > row.record.TextRank() {
			row.record = v
		}
		if aliases := cells[colAliases]; aliases != "" {
			row.aliases = append(row.aliases, strings.Split(aliases, listSeparator)...)
		}
	}
	for _, cells := range findings {
		add(cells)
	}
	for _, cells := range suppressed {
		add(cells[2:]) // The VEX status and justification precede the finding.
	}
	for _, cells := range accepted {
		add(cells[1:]) // The expiry precedes the finding.
	}
}

// cells returns the vulnerability rows in ID order.
func (rows vulnerabilityRows) cells() [][]string {
	cells := make([][]string, 0, len(rows.selected))
	for _, id := range slices.Sorted(maps.Keys(rows.selected)) {
		row := rows.selected[id]
		pair := rows.cvss[id]
		v := row.record
		cells = append(cells, []string{id, joinList(row.aliases), string(severities[row.severity]), pair.score, pair.vector,
			cleanCell(v.Title), cleanCell(v.Description), cleanCell(v.URL)})
	}
	return cells
}

// findingRows returns the lines of the file of an image, in their order:
// the findings of the selected severities only.
func (o options) findingRows(findings []scanner.Finding, workloads string) []findingRow {
	rows := make([]findingRow, 0, len(findings))
	for i, finding := range findings {
		if row := o.findingRow(finding, workloads, i); o.selected[row.severity] {
			rows = append(rows, row)
		}
	}
	slices.SortFunc(rows, compareFindings)
	return rows
}

// suppressedRows returns the lines of suppressed.csv for one image, in the
// order their findings would have in the file of the image. Findings of a
// severity that is not selected are left out here too.
func (o options) suppressedRows(suppressed []Suppressed, workloads, file string, offset int) [][]string {
	rows := make([]decisionRow, 0, len(suppressed))
	for i, s := range suppressed {
		finding := o.findingRow(s.Finding, workloads, offset+i)
		if !o.selected[finding.severity] {
			continue
		}
		rows = append(rows, newDecisionRow(finding,
			[]string{cleanCell(string(s.Status)), cleanCell(string(s.Justification))},
			[]string{file, cleanCell(s.Document), cleanCell(s.ImpactStatement)}))
	}
	return sortedDecisionLines(rows)
}

// acceptedRows returns the accepted findings of the selected severities for one image.
func (o options) acceptedRows(accepted []Accepted, workloads, file string, offset int) [][]string {
	rows := make([]decisionRow, 0, len(accepted))
	for i, a := range accepted {
		finding := o.findingRow(a.Finding, workloads, offset+i)
		if !o.selected[finding.severity] {
			continue
		}
		rows = append(rows, newDecisionRow(finding, []string{a.Expires.UTC().Format(time.RFC3339Nano)},
			[]string{file, cleanCell(a.Document), cleanCell(a.Author), a.Timestamp.UTC().Format(time.RFC3339Nano), cleanCell(a.Reason)}))
	}
	return sortedDecisionLines(rows)
}

func newDecisionRow(finding findingRow, prefix, details []string) decisionRow {
	// The decision columns break ties before the finding's dates.
	dates := finding.cells[colPublishedDate:]
	finding.cells = finding.cells[:colPublishedDate]
	return decisionRow{finding: finding, cells: slices.Concat(prefix, finding.cells, details, dates)}
}

func sortedDecisionLines(rows []decisionRow) [][]string {
	slices.SortFunc(rows, func(a, b decisionRow) int {
		return cmp.Or(compareFindings(a.finding, b.finding), slices.Compare(a.cells, b.cells))
	})

	lines := make([][]string, 0, len(rows))
	for _, row := range rows {
		lines = append(lines, row.cells)
	}
	return lines
}

// findingRow turns a finding into a line. The severity and the fix state
// are made one of the values of the format, and the kev column is filled
// only when the engine has a known-exploited list.
func (o options) findingRow(f scanner.Finding, workloads string, index int) findingRow {
	severity := scanner.ParseSeverity(string(f.Severity))

	state := f.State
	switch state {
	case scanner.FixStateFixed, scanner.FixStateNotFixed, scanner.FixStateWontFix:
	default:
		state = scanner.FixStateUnknown
	}

	// The aliases are the other IDs of the finding, so its own ID is not one.
	id := cleanCell(f.ID)
	aliases := slices.DeleteFunc(slices.Clone(f.Aliases), func(alias string) bool {
		return listEntry(alias) == listEntry(f.ID)
	})

	kev := ""
	if o.knownExploited && f.KEV {
		kev = kevMark
	}

	row := findingRow{severity: slices.Index(severities, severity), published: f.Published}
	row.firstSeen = o.firstSeen(o.image, index).UTC()
	risk := formatNumber(f.Risk)
	if risk != "" {
		row.hasRisk = true
		// The text was made by formatNumber, so it always parses.
		row.risk, _ = strconv.ParseFloat(risk, 64)
	}

	row.cells = make([]string, len(findingHeader))
	row.cells[colSeverity] = string(severity)
	row.cells[colState] = string(state)
	row.cells[colID] = id
	row.cells[colAliases] = joinList(aliases)
	row.cells[colPackage] = cleanCell(f.Package)
	row.cells[colVersion] = cleanCell(f.Version)
	row.cells[colFix] = joinList(f.Fix)
	row.cells[colType] = cleanCell(f.Type)
	row.cells[colEPSS] = formatNumber(f.EPSS)
	row.cells[colKEV] = kev
	row.cells[colRisk] = risk
	row.cells[colLocation] = cleanCell(f.Location)
	row.cells[colWorkloads] = workloads
	if f.Published != nil {
		row.cells[colPublishedDate] = f.Published.UTC().Format(time.DateOnly)
	}
	row.cells[colFirstSeen] = row.firstSeen.Format(time.DateOnly)
	return row
}

// compareFindings orders the lines of the file of an image. The end-of-life
// finding comes first, then findings with a risk score, highest first.
// Findings without a score follow from critical down to unknown.
// Within a score or a severity the order is by ID, package and version,
// then by severity and by the other cells from left to right, so that two
// lines that differ always have the same order.
func compareFindings(a, b findingRow) int {
	switch {
	case a.cells[colID] == scanner.EndOfLifeID && b.cells[colID] != scanner.EndOfLifeID:
		return -1
	case b.cells[colID] == scanner.EndOfLifeID && a.cells[colID] != scanner.EndOfLifeID:
		return 1
	case a.hasRisk != b.hasRisk:
		if a.hasRisk {
			return -1
		}
		return 1
	case a.hasRisk:
		if c := cmp.Compare(b.risk, a.risk); c != 0 {
			return c
		}
	default:
		if c := cmp.Compare(a.severity, b.severity); c != 0 {
			return c
		}
	}
	return cmp.Or(
		strings.Compare(a.cells[colID], b.cells[colID]),
		strings.Compare(a.cells[colPackage], b.cells[colPackage]),
		strings.Compare(a.cells[colVersion], b.cells[colVersion]),
		cmp.Compare(a.severity, b.severity),
		slices.Compare(a.cells, b.cells),
	)
}

// cellsOf returns the cells of the lines, without their sort keys.
func cellsOf(rows []findingRow) [][]string {
	cells := make([][]string, 0, len(rows))
	for _, row := range rows {
		cells = append(cells, row.cells)
	}
	return cells
}

// formatNumber writes an EPSS probability or a risk score with at most two
// decimals and no trailing zero: 1.6, 1.26, 12 and 0. A score that is
// missing or not a number is written as nothing.
func formatNumber(v *float64) string {
	if v == nil || math.IsNaN(*v) || math.IsInf(*v, 0) {
		return ""
	}
	s := strconv.FormatFloat(*v, 'f', 2, 64)
	s = strings.TrimSuffix(strings.TrimRight(s, "0"), ".")
	if s == "-0" {
		return "0"
	}
	return s
}
