package pinning

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
)

// ComputeDiff generates a human-readable unified-style diff between two ToolSnapshots.
func ComputeDiff(oldSnap, newSnap ToolSnapshot) string {
	var sections []string

	if oldSnap.Title != newSnap.Title {
		sections = append(sections, formatFieldDiff("title", oldSnap.Title, newSnap.Title))
	}
	if oldSnap.Description != newSnap.Description {
		sections = append(sections, formatFieldDiff("description", oldSnap.Description, newSnap.Description))
	}
	if oldSnap.InputSchema != newSnap.InputSchema {
		sections = append(sections, formatFieldDiff("inputSchema", prettyJSON(oldSnap.InputSchema), prettyJSON(newSnap.InputSchema)))
	}
	if oldSnap.Annotations != newSnap.Annotations {
		sections = append(sections, formatFieldDiff("annotations", prettyJSON(oldSnap.Annotations), prettyJSON(newSnap.Annotations)))
	}

	if len(sections) == 0 {
		return "(no visible field differences)"
	}
	return strings.Join(sections, "\n\n")
}

func formatFieldDiff(field, oldVal, newVal string) string {
	oldLines := splitLines(oldVal)
	newLines := splitLines(newVal)

	var sb strings.Builder
	fmt.Fprintf(&sb, "--- %s (pinned)\n+++ %s (observed)\n", field, field)

	// Compute LCS line-by-line diff for clean readability.
	m, n := len(oldLines), len(newLines)
	dp := make([][]int, m+1)
	for i := range dp {
		dp[i] = make([]int, n+1)
	}
	for i := m - 1; i >= 0; i-- {
		for j := n - 1; j >= 0; j-- {
			if oldLines[i] == newLines[j] {
				dp[i][j] = dp[i+1][j+1] + 1
			} else if dp[i+1][j] >= dp[i][j+1] {
				dp[i][j] = dp[i+1][j]
			} else {
				dp[i][j] = dp[i][j+1]
			}
		}
	}

	i, j := 0, 0
	for i < m && j < n {
		if oldLines[i] == newLines[j] {
			sb.WriteString("  " + oldLines[i] + "\n")
			i++
			j++
		} else if dp[i+1][j] >= dp[i][j+1] {
			sb.WriteString("- " + oldLines[i] + "\n")
			i++
		} else {
			sb.WriteString("+ " + newLines[j] + "\n")
			j++
		}
	}
	for ; i < m; i++ {
		sb.WriteString("- " + oldLines[i] + "\n")
	}
	for ; j < n; j++ {
		sb.WriteString("+ " + newLines[j] + "\n")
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
	if trimmed == "" || trimmed == "null" {
		return ""
	}
	var out bytes.Buffer
	if err := json.Indent(&out, []byte(trimmed), "", "  "); err != nil {
		return trimmed
	}
	return out.String()
}
