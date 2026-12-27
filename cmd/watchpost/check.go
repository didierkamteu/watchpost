package main

import (
	"fmt"
	"io"
	"strings"

	"github.com/didierkamteu/watchpost/internal/baseline"
	"github.com/didierkamteu/watchpost/internal/config"
	"github.com/didierkamteu/watchpost/internal/integrity"
	"github.com/didierkamteu/watchpost/internal/scanner"
)

func runCheck(args []string, stdout, stderr io.Writer) int {
	const help = `Utilisation
  watchpost check --config <chemin>

Codes de sortie
  0  Vérification conforme
  1  Écarts détectés
  2  Erreur ou vérification incomplète
  3  Référence, signature ou périmètre invalide`
	if len(args) == 1 && (args[0] == "--help" || args[0] == "-h") {
		fmt.Fprintln(stdout, help)
		return 0
	}
	if len(args) != 2 || args[0] != "--config" || args[1] == "" {
		fmt.Fprintln(stderr, help)
		return 2
	}
	cfg, err := config.Load(args[1])
	if err != nil {
		fmt.Fprintf(stderr, "Configuration refusée (%q).\n", err.Error())
		return 2
	}
	ref, err := baseline.Load(cfg.Baseline, cfg.PublicKey)
	if err != nil {
		fmt.Fprintf(stderr, "Référence refusée (%q).\n", err.Error())
		return 3
	}
	scope, err := baseline.ScopeHash(cfg.Directories, cfg.Exclude)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	if ref.ScopeHash != scope {
		fmt.Fprintln(stderr, "Le périmètre de la référence (scope_hash) ne correspond pas à la configuration.")
		return 3
	}

	report := integrity.Compare(ref, scanner.Scan(cfg.Directories, cfg.Exclude))
	if err := writeReport(stdout, report); err != nil {
		fmt.Fprintln(stderr, "Écriture du rapport impossible.")
		return 2
	}
	if report.Incomplete {
		fmt.Fprintln(stderr, "Vérification incomplète.")
		return 2
	}
	if len(report.Findings) != 0 {
		return 1
	}
	return 0
}

func writeReport(out io.Writer, report integrity.Report) error {
	if !report.Incomplete && len(report.Findings) == 0 {
		_, err := fmt.Fprintln(out, "Vérification conforme.")
		return err
	}
	for _, finding := range report.Findings {
		var status string
		switch finding.Kind {
		case integrity.Created:
			status = "créée"
		case integrity.Deleted:
			status = "supprimée"
		case integrity.Modified:
			status = "modifiée (" + strings.Join(finding.Fields, ", ") + ")"
		case integrity.Unverified:
			status = "non vérifiée"
		}
		if _, err := fmt.Fprintf(out, "%q  %s\n", finding.Path, status); err != nil {
			return err
		}
	}
	return nil
}
