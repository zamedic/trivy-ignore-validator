package output

import (
	"fmt"

	"github.com/zamedic/trivy-ignore-validator/internal/osv"
)

// TextOutput prints results in human-readable text format.
func TextOutput(results []osv.Result) {
	invalid := osv.FilterInvalid(results)
	valid := osv.FilterValid(results)

	if len(invalid) > 0 {
		fmt.Println("❌ Invalid ignores (fix available):")
		for _, r := range invalid {
			fmt.Printf("  ❌ %s: fixed in %s\n", r.ID, r.FixedVersion)
		}
	}

	if len(valid) > 0 {
		fmt.Println("✅ Valid ignores (no fix known):")
		for _, r := range valid {
			fmt.Printf("  ✅ %s: no fix known\n", r.ID)
		}
	}

	fmt.Printf("\n%d invalid, %d valid out of %d total\n", len(invalid), len(valid), len(results))
}
