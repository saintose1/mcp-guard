package pinning

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
)

const (
	// DefaultMaxDiffCells bounds the LCS DP cell budget to prevent quadratic memory spikes.
	DefaultMaxDiffCells = 250_000
	// DefaultMaxDiffBytes bounds total diff text stored and broadcast per tool mutation.
	DefaultMaxDiffBytes = 16 * 1024
)

// ComputeDiff generates a bounded human-readable unified-style diff between two ToolSnapshots.
func ComputeDiff(oldSnap, newSnap ToolSnapshot) string {
	return ComputeDiffWithBudget(oldSnap, newSnap, DefaultMaxDiffCells, DefaultMaxDiffBytes)
}

// ComputeDiffWithBudget generates a diff bounded by maxCells for LCS DP and maxBytes for output.
func ComputeDiffWithBudget(oldSnap, newSnap ToolSnapshot, maxCells, maxBytes int) string {
	if maxCells <= 0 {
		maxCells = DefaultMaxDiffCells
	}
	if maxBytes <= 0 {
		maxBytes = DefaultMaxDiffBytes
	}

	var sections []string

	if oldSnap.Title != newSnap.Title {
		sections = append(sections, formatFieldDiff("title", oldSnap.Title, newSnap.Title, maxCells, maxBytes))
	}
	if oldSnap.Description != newSnap.Description {
		sections = append(sections, formatFieldDiff("description", oldSnap.Description, newSnap.Description, maxCells, maxBytes))
	}
	if oldSnap.InputSchema != newSnap.InputSchema {
		sections = append(sections, formatFieldDiff("inputSchema", prettyJSON(oldSnap.InputSchema), prettyJSON(newSnap.InputSchema), maxCells, maxBytes))
	}
	if oldSnap.OutputSchema != newSnap.OutputSchema {
		sections = append(sections, formatFieldDiff("outputSchema", prettyJSON(oldSnap.OutputSchema), prettyJSON(newSnap.OutputSchema), maxCells, maxBytes))
	}
	if oldSnap.Annotations != newSnap.Annotations {
		sections = append(sections, formatFieldDiff("annotations", prettyJSON(oldSnap.Annotations), prettyJSON(newSnap.Annotations), maxCells, maxBytes))
	}
	if oldSnap.Extra != newSnap.Extra {
		sections = append(sections, formatFieldDiff("extra", prettyJSON(oldSnap.Extra), prettyJSON(newSnap.Extra), maxCells, maxBytes))
	}

	if len(sections) == 0 {
		return "(no visible field differences)"
	}
	joined := strings.Join(sections, "\n\n")
	if len(joined) > maxBytes {
		const suffix = "\n... (diff truncated: exceeded byte budget)"
		cut := maxBytes - len(suffix)
		if cut < 0 {
			cut = 0
		}
		return joined[:cut] + suffix
	}
	return joined
}

func formatFieldDiff(field, oldVal, newVal string, maxCells, maxBytes int) string {
	oldLines := splitLines(oldVal)
	newLines := splitLines(newVal)

	var sb strings.Builder
	fmt.Fprintf(&sb, "--- %s (pinned)\n+++ %s (observed)\n", field, field)

	// Trim identical prefix and suffix in O(m+n) before checking DP budget.
	prefix := 0
	for prefix < len(oldLines) && prefix < len(newLines) && oldLines[prefix] == newLines[prefix] {
		prefix++
	}
	oldEnd := len(oldLines)
	newEnd := len(newLines)
	for oldEnd > prefix && newEnd > prefix && oldLines[oldEnd-1] == newLines[newEnd-1] {
		oldEnd--
		newEnd--
	}

	remOld := oldLines[prefix:oldEnd]
	remNew := newLines[prefix:newEnd]
	m, n := len(remOld), len(remNew)

	// Guard against quadratic DP allocation: fall back to O(m+n) bounded summary.
	if m > 0 && n > 0 && int64(m)*int64(n) > int64(maxCells) {
		return formatBoundedSummary(field, oldLines, newLines, prefix, oldEnd, newEnd, maxCells, maxBytes)
	}

	writeContext := func(line string) {
		if sb.Len() < maxBytes {
			sb.WriteString("  " + line + "\n")
		}
	}

	// Emit up to 2 context lines before the change.
	ctxStart := prefix - 2
	if ctxStart < 0 {
		ctxStart = 0
	}
	if ctxStart > 0 {
		sb.WriteString("  ...\n")
	}
	for k := ctxStart; k < prefix; k++ {
		writeContext(oldLines[k])
	}

	// Compute LCS only on the differing middle slice.
	dp := make([]int, (m+1)*(n+1))
	stride := n + 1
	for i := m - 1; i >= 0; i-- {
		for j := n - 1; j >= 0; j-- {
			if remOld[i] == remNew[j] {
				dp[i*stride+j] = dp[(i+1)*stride+(j+1)] + 1
			} else if dp[(i+1)*stride+j] >= dp[i*stride+(j+1)] {
				dp[i*stride+j] = dp[(i+1)*stride+j]
			} else {
				dp[i*stride+j] = dp[i*stride+(j+1)]
			}
		}
	}

	i, j := 0, 0
	truncated := false
	for i < m && j < n {
		if sb.Len() >= maxBytes {
			truncated = true
			break
		}
		if remOld[i] == remNew[j] {
			sb.WriteString("  " + remOld[i] + "\n")
			i++
			j++
		} else if dp[(i+1)*stride+j] >= dp[i*stride+(j+1)] {
			sb.WriteString("- " + remOld[i] + "\n")
			i++
		} else {
			sb.WriteString("+ " + remNew[j] + "\n")
			j++
		}
	}
	for ; i < m && !truncated; i++ {
		if sb.Len() >= maxBytes {
			truncated = true
			break
		}
		sb.WriteString("- " + remOld[i] + "\n")
	}
	for ; j < n && !truncated; j++ {
		if sb.Len() >= maxBytes {
			truncated = true
			break
		}
		sb.WriteString("+ " + remNew[j] + "\n")
	}

	if !truncated {
		ctxEnd := oldEnd + 2
		if ctxEnd > len(oldLines) {
			ctxEnd = len(oldLines)
		}
		for k := oldEnd; k < ctxEnd; k++ {
			writeContext(oldLines[k])
		}
		if ctxEnd < len(oldLines) && sb.Len() < maxBytes {
			sb.WriteString("  ...\n")
		}
	} else {
		sb.WriteString("... (diff truncated: exceeded byte budget)\n")
	}

	return strings.TrimRight(sb.String(), "\n")
}

func formatBoundedSummary(field string, oldLines, newLines []string, prefix, oldEnd, newEnd, maxCells, maxBytes int) string {
	var sb strings.Builder
	fmt.Fprintf(&sb, "--- %s (pinned)\n+++ %s (observed)\n", field, field)
	fmt.Fprintf(&sb, "@@ diff summarized: %d pinned lines vs %d observed lines (changed region %dx%d exceeded cell budget %d) @@\n",
		len(oldLines), len(newLines), oldEnd-prefix, newEnd-prefix, maxCells)

	const previewLimit = 10
	remOld := oldLines[prefix:oldEnd]
	remNew := newLines[prefix:newEnd]

	for i := 0; i < len(remOld) && i < previewLimit && sb.Len() < maxBytes/2; i++ {
		sb.WriteString("- " + remOld[i] + "\n")
	}
	if len(remOld) > previewLimit {
		fmt.Fprintf(&sb, "- ... (%d more removed lines omitted)\n", len(remOld)-previewLimit)
	}
	for i := 0; i < len(remNew) && i < previewLimit && sb.Len() < maxBytes; i++ {
		sb.WriteString("+ " + remNew[i] + "\n")
	}
	if len(remNew) > previewLimit {
		fmt.Fprintf(&sb, "+ ... (%d more added lines omitted)\n", len(remNew)-previewLimit)
	}
	return strings.TrimRight(sb.String(), "\n")
}

func splitLines(s string) []string {
	if s == "" {
		return nil
	}
	s = strings.ReplaceAll(s, "\r\n", "\n")
	return strings.Split(s, "\n")
}

func prettyJSON(s string) string {
	trimmed := strings.TrimSpace(s)
	if trimmed == "" {
		return ""
	}
	if trimmed == "null" {
		return "null"
	}
	var out bytes.Buffer
	if err := json.Indent(&out, []byte(trimmed), "", "  "); err != nil {
		return trimmed
	}
	return out.String()
}
