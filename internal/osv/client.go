package osv

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"sync"
)

const osvAPIBase = "https://api.osv.dev/v1/vulns"

// Result holds the check result for a single vulnerability ID.
type Result struct {
	ID           string `json:"id"`
	FixedVersion string `json:"fixed_version,omitempty"`
}

// Response is the OSV API response structure.
type Response struct {
	Affected []AffectedEntry `json:"affected"`
}

type AffectedEntry struct {
	Ranges []AffectedRange `json:"ranges"`
}

type AffectedRange struct {
	Events []RangeEvent `json:"events"`
}

type RangeEvent struct {
	Fixed string `json:"fixed,omitempty"`
}

// QueryOSV queries OSV.dev for a vulnerability ID.
// Returns nil on 404 or other errors (treated as unknown/valid).
func QueryOSV(vulnID string) (*Response, error) {
	url := fmt.Sprintf("%s/%s", osvAPIBase, vulnID)
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusNotFound {
		return nil, nil
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("OSV API returned status %d", resp.StatusCode)
	}

	var r Response
	if err := json.NewDecoder(resp.Body).Decode(&r); err != nil {
		return nil, err
	}
	return &r, nil
}

// GetFixedVersion extracts the first fixed version from an OSV response.
// Returns "" if no fix is recorded.
func GetFixedVersion(response *Response) string {
	if response == nil {
		return ""
	}
	for _, affected := range response.Affected {
		for _, r := range affected.Ranges {
			for _, ev := range r.Events {
				if ev.Fixed != "" {
					return ev.Fixed
				}
			}
		}
	}
	return ""
}

// CheckVulnerability checks a single vulnerability ID against OSV.
// Returns Result{ID, FixedVersion} where FixedVersion is "" if no fix known.
func CheckVulnerability(vulnID string) Result {
	resp, err := QueryOSV(vulnID)
	if err != nil || resp == nil {
		// 404 or error → treat as unknown → assume no fix
		return Result{ID: vulnID}
	}
	fixed := GetFixedVersion(resp)
	return Result{ID: vulnID, FixedVersion: fixed}
}

// CheckVulnerabilities checks multiple IDs in parallel.
func CheckVulnerabilities(vulnIDs []string, maxWorkers int) []Result {
	if maxWorkers <= 0 {
		maxWorkers = 10
	}
	sem := make(chan struct{}, maxWorkers)
	var wg sync.WaitGroup
	results := make([]Result, len(vulnIDs))

	for i, vid := range vulnIDs {
		wg.Add(1)
		go func(idx int, id string) {
			sem <- struct{}{}
			defer func() { <-sem; wg.Done() }()
			results[idx] = CheckVulnerability(id)
		}(i, vid)
	}
	wg.Wait()

	return results
}

// FilterInvalid returns results where a fix is available.
func FilterInvalid(results []Result) []Result {
	var out []Result
	for _, r := range results {
		if r.FixedVersion != "" {
			out = append(out, r)
		}
	}
	return out
}

// FilterValid returns results where no fix is known.
func FilterValid(results []Result) []Result {
	var out []Result
	for _, r := range results {
		if r.FixedVersion == "" {
			out = append(out, r)
		}
	}
	return out
}

// FormatResults formats a slice of results as "id: fixed_version" strings.
func FormatResults(results []Result) []string {
	var out []string
	for _, r := range results {
		if r.FixedVersion != "" {
			out = append(out, fmt.Sprintf("%s: fixed in %s", r.ID, r.FixedVersion))
		} else {
			out = append(out, fmt.Sprintf("%s: no fix known", r.ID))
		}
	}
	return out
}

// HasInvalid checks whether any result has a fix available.
func HasInvalid(results []Result) bool {
	for _, r := range results {
		if r.FixedVersion != "" {
			return true
		}
	}
	return false
}

// ParseVulnID extracts the base ID from potentially noisy input.
// OSV IDs are of the form "ecosystem/ID" or just "ID".
// We want to preserve the full OSV-style ID as passed.
func NormalizeVulnID(id string) string {
	id = strings.TrimSpace(id)
	// OSV uses "ecosystem/ID" format in some cases
	// but trivyignore entries are typically plain CVE/GHSA IDs.
	return id
}
