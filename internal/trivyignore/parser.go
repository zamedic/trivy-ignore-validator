package trivyignore

import "strings"

// Parse parses a .trivyignore file and returns a list of vulnerability IDs.
func Parse(content string) []string {
	var ids []string
	for _, line := range strings.Split(content, "\n") {
		stripped := strings.TrimSpace(line)
		if stripped == "" || strings.HasPrefix(stripped, "#") {
			continue
		}
		// Remove inline comments
		if idx := strings.Index(stripped, " #"); idx != -1 {
			stripped = strings.TrimSpace(stripped[:idx])
		}
		if stripped != "" {
			ids = append(ids, stripped)
		}
	}
	return ids
}
