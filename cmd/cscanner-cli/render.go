package main

import (
	"fmt"
	"io"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"cscanner/internal/protocol/v1"
)

// writeTable prints a header and rows aligned in columns. Cells are printed as
// given: no hash or identifier is shortened, because an operator who copies a
// value out of this table must copy the real one.
func writeTable(w io.Writer, header []string, rows [][]string) {
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, strings.Join(clean(header), "\t"))
	for _, row := range rows {
		fmt.Fprintln(tw, strings.Join(clean(row), "\t"))
	}
	_ = tw.Flush()
}

// clean keeps one cell on one line: a newline or a tab inside a server message
// would otherwise break the columns.
func clean(cells []string) []string {
	out := make([]string, len(cells))
	for i, cell := range cells {
		cell = strings.ReplaceAll(cell, "\t", " ")
		cell = strings.ReplaceAll(cell, "\r", " ")
		cell = strings.ReplaceAll(cell, "\n", " ")
		if cell == "" {
			cell = "-"
		}
		out[i] = cell
	}
	return out
}

// stamp formats a time in UTC so a table read on two hosts compares directly.
func stamp(t time.Time) string {
	if t.IsZero() {
		return "-"
	}
	return t.UTC().Format(time.RFC3339)
}

// stampPtr formats an optional time, such as a wave's window close.
func stampPtr(t *time.Time) string {
	if t == nil {
		return "-"
	}
	return stamp(*t)
}

// waveTargets describes what a wave covers, in the same words the plan uses.
func waveTargets(w v1.RolloutWaveView) string {
	parts := make([]string, 0, 3)
	if w.Percent > 0 {
		parts = append(parts, strconv.Itoa(w.Percent)+"%")
	}
	if len(w.DeviceIDs) > 0 {
		parts = append(parts, "devices "+strings.Join(w.DeviceIDs, ","))
	}
	if len(w.Groups) > 0 {
		parts = append(parts, "groups "+strings.Join(w.Groups, ","))
	}
	if w.PromoteOnHealth {
		parts = append(parts, "promote on health")
	}
	if len(parts) == 0 {
		return "-"
	}
	return strings.Join(parts, ", ")
}
