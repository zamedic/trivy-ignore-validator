package output

import (
	"fmt"
	"strings"

	"github.com/zamedic/trivy-ignore-validator/internal/osv"
)

// FormatAzureDevOpsMarkdown formats results as Azure Pipelines Markdown summary.
func FormatAzureDevOpsMarkdown(results []osv.Result) string {
	var b strings.Builder
	b.WriteString("## Trivy Ignore Validation Results\n\n")
	b.WriteString("| Vulnerability ID | Status | Fixed Version |\n")
	b.WriteString("|---|---|---|\n")
	for _, r := range results {
		if r.FixedVersion != "" {
			b.WriteString(fmt.Sprintf("| `%s` | ❌ Invalid ignore | `%s` |\n", r.ID, r.FixedVersion))
		} else {
			b.WriteString(fmt.Sprintf("| `%s` | ✅ Valid ignore | — |\n", r.ID))
		}
	}
	return b.String()
}

// FormatAzureDevOpsAnnotations produces Azure Pipeline log annotations for invalid ignores.
func FormatAzureDevOpsAnnotations(results []osv.Result) []map[string]string {
	var annotations []map[string]string
	for _, r := range results {
		if r.FixedVersion != "" {
			annotations = append(annotations, map[string]string{
				"type":     "error",
				"message":  fmt.Sprintf("Trivy ignore for %s is invalid: a fix is available in version %s", r.ID, r.FixedVersion),
				"category": "TrivyIgnoreValidation",
			})
		}
	}
	return annotations
}
