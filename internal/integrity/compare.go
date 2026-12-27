// Package integrity compare un inventaire à une référence authentifiée.
package integrity

import (
	"maps"
	"path/filepath"
	"slices"

	"github.com/didierkamteu/watchpost/internal/baseline"
	"github.com/didierkamteu/watchpost/internal/scanner"
)

type Kind int

const (
	Created Kind = iota
	Deleted
	Modified
	Unverified
)

type Finding struct {
	Path   string
	Kind   Kind
	Fields []string
}

type Report struct {
	Findings   []Finding
	Incomplete bool
}

// Compare produit au plus un constat par chemin, dans l’ordre des chemins bruts.
// La référence doit avoir été validée par baseline.Load.
func Compare(ref baseline.Baseline, scan scanner.Result) Report {
	current := make(map[string]*scanner.Entry, len(ref.Entries))
	for path := range ref.Entries {
		current[path] = nil
	}
	for i := range scan.Entries {
		entry := &scan.Entries[i]
		current[entry.Path] = entry
	}

	// Une erreur peut survenir avant même l’obtention des métadonnées.
	failed := make(map[string]bool, len(scan.Errors))
	for _, issue := range scan.Errors {
		failed[issue.Path] = true
		current[issue.Path] = nil
	}

	report := Report{Incomplete: scan.Incomplete || len(failed) != 0}
	for _, path := range slices.Sorted(maps.Keys(current)) {
		expected, known := ref.Entries[path]
		found := current[path]
		finding := Finding{Path: path}
		switch {
		case blocked(path, failed):
			finding.Kind = Unverified
		case found == nil:
			// Sans erreur localisée, on ne peut attribuer les absences à une suppression.
			if scan.Incomplete && len(failed) == 0 {
				finding.Kind = Unverified
			} else {
				finding.Kind = Deleted
			}
		case !known:
			finding.Kind = Created
		default:
			finding.Fields = changedFields(expected, *found)
			if len(finding.Fields) == 0 {
				continue
			}
			finding.Kind = Modified
		}
		report.Findings = append(report.Findings, finding)
	}
	return report
}

// Remonter les composants évite de confondre /srv/app et /srv/app-old.
func blocked(path string, failed map[string]bool) bool {
	if len(failed) == 0 {
		return false
	}
	for {
		if failed[path] {
			return true
		}
		parent := filepath.Dir(path)
		if parent == path {
			return false
		}
		path = parent
	}
}

func changedFields(expected baseline.Entry, found scanner.Entry) []string {
	var fields []string
	if expected.Type != found.Type {
		fields = append(fields, "type")
	} else if found.Type == "file" && (expected.SHA256 != found.SHA256 || *expected.Size != found.Size) {
		fields = append(fields, "contenu")
	} else if found.Type == "symlink" && expected.Target != found.Target {
		fields = append(fields, "cible")
	}
	if *expected.Mode != found.Mode {
		fields = append(fields, "mode")
	}
	if *expected.UID != found.UID {
		fields = append(fields, "UID")
	}
	if *expected.GID != found.GID {
		fields = append(fields, "GID")
	}
	return fields
}
