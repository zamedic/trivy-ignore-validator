package output

import "github.com/zamedic/trivy-ignore-validator/internal/osv"

// JSONOutput is the JSON output structure.
type JSONOutput struct {
	Total          int              `json:"total"`
	ValidIgnores   []osv.Result     `json:"valid_ignores"`
	InvalidIgnores []osv.Result    `json:"invalid_ignores"`
}
