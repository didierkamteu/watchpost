package main

import (
	"fmt"
	"io"
	"os"

	"github.com/didierkamteu/watchpost/internal/baseline"
	"github.com/didierkamteu/watchpost/internal/config"
)

var version = "dev"

const usage = `Watchpost surveille l’intégrité des fichiers sous Linux.

Utilisation
  watchpost [--help | --version]
  watchpost validate --config <chemin>
  watchpost baseline --config <chemin> --out <fichier>

Commandes
  validate     Vérifier la configuration JSON.
  baseline     Créer une référence JSON sans écraser un fichier existant.

Options
  -h, --help   Afficher cette aide.
  --version    Afficher la version de Watchpost.
`

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	switch {
	case len(args) == 0:
		fmt.Fprint(stdout, usage)
	case args[0] == "validate":
		return runValidate(args[1:], stdout, stderr)
	case args[0] == "baseline":
		return runBaseline(args[1:], stdout, stderr)
	case len(args) > 1:
		fmt.Fprintln(stderr, "watchpost accepte une seule option à la fois.")
		return 2
	case args[0] == "--help" || args[0] == "-h":
		fmt.Fprint(stdout, usage)
	case args[0] == "--version":
		fmt.Fprintln(stdout, "watchpost", version)
	default:
		fmt.Fprintf(stderr, "Argument inconnu %q. Consultez watchpost --help.\n", args[0])
		return 2
	}
	return 0
}

func runBaseline(args []string, stdout, stderr io.Writer) int {
	const help = "Utilisation\n  watchpost baseline --config <chemin> --out <fichier>"
	if len(args) == 1 && (args[0] == "--help" || args[0] == "-h") {
		fmt.Fprintln(stdout, help)
		return 0
	}
	if len(args) != 4 || args[1] == "" || args[3] == "" ||
		!(args[0] == "--config" && args[2] == "--out" || args[0] == "--out" && args[2] == "--config") {
		fmt.Fprintln(stderr, help)
		return 2
	}
	path, out := args[1], args[3]
	if args[0] == "--out" {
		path, out = out, path
	}
	cfg, err := config.Load(path)
	if err == nil {
		err = baseline.Create(cfg, out)
	}
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	fmt.Fprintf(stdout, "Référence créée dans %q.\n", out)
	return 0
}

func runValidate(args []string, stdout, stderr io.Writer) int {
	const help = "Utilisation\n  watchpost validate --config <chemin>"
	if len(args) == 1 && (args[0] == "--help" || args[0] == "-h") {
		fmt.Fprintln(stdout, help)
		return 0
	}
	if len(args) != 2 || args[0] != "--config" || args[1] == "" {
		fmt.Fprintln(stderr, help)
		return 2
	}
	if _, err := config.Load(args[1]); err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	fmt.Fprintln(stdout, "Configuration valide.")
	return 0
}
