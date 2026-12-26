package main

import (
	"fmt"
	"io"
	"os"

	"github.com/didierkamteu/watchpost/internal/config"
)

var version = "dev"

const usage = `Watchpost surveille l’intégrité des fichiers sous Linux.

Utilisation
  watchpost [--help | --version]
  watchpost validate --config <chemin>

Commandes
  validate     Vérifier la configuration JSON.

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
