package main

import (
	"fmt"
	"io"
	"os"

	"github.com/didierkamteu/watchpost/internal/baseline"
	"github.com/didierkamteu/watchpost/internal/config"
)

var version = "v0.1.0"

const usage = `Watchpost surveille l’intégrité des fichiers sous Linux.

Utilisation
  watchpost [--help | --version]
  watchpost validate --config <chemin>
  watchpost baseline --config <chemin> --out <fichier>
  watchpost keygen --out <dossier>
  watchpost sign --key <clé privée> <référence>
  watchpost check --config <chemin>

Commandes
  validate     Vérifier la configuration JSON.
  baseline     Créer une référence JSON sans écraser un fichier existant.
  keygen       Créer les clés Ed25519 private.key et public.key.
  sign         Valider la référence et écrire sa signature dans <référence>.sig.
  check        Comparer les fichiers à la référence signée.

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
	case args[0] == "keygen":
		return runKeygen(args[1:], stdout, stderr)
	case args[0] == "sign":
		return runSign(args[1:], stdout, stderr)
	case args[0] == "check":
		return runCheck(args[1:], stdout, stderr)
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

func runKeygen(args []string, stdout, stderr io.Writer) int {
	const help = "Utilisation\n  watchpost keygen --out <dossier>"
	if len(args) == 1 && (args[0] == "--help" || args[0] == "-h") {
		fmt.Fprintln(stdout, help)
		return 0
	}
	if len(args) != 2 || args[0] != "--out" || args[1] == "" {
		fmt.Fprintln(stderr, help)
		return 2
	}
	if err := baseline.GenerateKeys(args[1]); err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	fmt.Fprintf(stdout, "Clés Ed25519 créées dans %q.\n", args[1])
	return 0
}

func runSign(args []string, stdout, stderr io.Writer) int {
	const help = "Utilisation\n  watchpost sign --key <clé privée> <référence>"
	if len(args) == 1 && (args[0] == "--help" || args[0] == "-h") {
		fmt.Fprintln(stdout, help)
		return 0
	}
	if len(args) != 3 || args[0] != "--key" || args[1] == "" || args[2] == "" {
		fmt.Fprintln(stderr, help)
		return 2
	}
	if err := baseline.Sign(args[1], args[2]); err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	fmt.Fprintf(stdout, "Signature créée dans %q.\n", args[2]+".sig")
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
