package main

import (
	"fmt"
	"io"
	"os"
)

var version = "dev"

const usage = `Watchpost surveille l’intégrité des fichiers sous Linux.

Utilisation
  watchpost [--help | --version]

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
