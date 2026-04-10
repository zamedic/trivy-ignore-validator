package main

import (
	"encoding/json"
	"fmt"
	"os"

	"github.com/spf13/cobra"
	"github.com/zamedic/trivy-ignore-validator/internal/osv"
	"github.com/zamedic/trivy-ignore-validator/internal/output"
	"github.com/zamedic/trivy-ignore-validator/internal/trivyignore"
)

var (
	fileFlag        string
	jsonFlag        bool
	azureDevOpsFlag bool
	workersFlag     int
)

func main() {
	os.Exit(run())
}

func run() int {
	rootCmd := &cobra.Command{
		Use:   "validate",
		Short: "Validate .trivyignore entries against OSV.dev",
		RunE:  runValidate,
	}

	rootCmd.Flags().StringVarP(&fileFlag, "file", "f", "", "Path to the .trivyignore file (required)")
	rootCmd.Flags().BoolVar(&jsonFlag, "json", false, "Output results as JSON")
	rootCmd.Flags().BoolVar(&azureDevOpsFlag, "azure-devops", false, "Include Azure Pipelines Markdown summary")
	rootCmd.Flags().IntVar(&workersFlag, "workers", 10, "Number of parallel OSV API requests")

	if err := rootCmd.Execute(); err != nil {
		return 2
	}
	return 0
}

func runValidate(cmd *cobra.Command, args []string) error {
	if fileFlag == "" {
		return fmt.Errorf("--file is required")
	}

	content, err := os.ReadFile(fileFlag)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error: file not found: %s\n", fileFlag)
		os.Exit(2)
		return nil
	}

	vulnIDs := trivyignore.Parse(string(content))
	if len(vulnIDs) == 0 {
		fmt.Println("No vulnerability IDs found in trivyignore file.")
		return nil
	}

	results := osv.CheckVulnerabilities(vulnIDs, workersFlag)

	invalid := make([]osv.Result, 0)
	valid := make([]osv.Result, 0)
	for _, r := range results {
		if r.FixedVersion != "" {
			invalid = append(invalid, r)
		} else {
			valid = append(valid, r)
		}
	}

	if jsonFlag {
		out := output.JSONOutput{
			Total:          len(results),
			ValidIgnores:    valid,
			InvalidIgnores:  invalid,
		}
		b, _ := json.MarshalIndent(out, "", "  ")
		fmt.Println(string(b))
		if len(invalid) > 0 {
			os.Exit(1)
		}
		return nil
	}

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

	if azureDevOpsFlag {
		fmt.Println()
		fmt.Print(output.FormatAzureDevOpsMarkdown(results))
	}

	if len(invalid) > 0 {
		os.Exit(1)
	}
	return nil
}
