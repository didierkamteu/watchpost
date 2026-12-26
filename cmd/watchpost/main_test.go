package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRunHelp(t *testing.T) {
	for _, args := range [][]string{nil, {"--help"}, {"-h"}} {
		var stdout, stderr strings.Builder
		code := run(args, &stdout, &stderr)
		if code != 0 || stderr.Len() != 0 {
			t.Fatalf("arguments %q, code %d, erreur %q", args, code, stderr.String())
		}
		for _, want := range []string{"watchpost", "--help", "--version", "validate --config <chemin>"} {
			if !strings.Contains(stdout.String(), want) {
				t.Errorf("arguments %q, texte absent de l’aide %q", args, want)
			}
		}
	}
}

func TestRunValidateExamples(t *testing.T) {
	for _, name := range []string{"config.json", "etc.json"} {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join("..", "..", "examples", name)
			var stdout, stderr strings.Builder
			code := run([]string{"validate", "--config", path}, &stdout, &stderr)
			if code != 0 || stderr.Len() != 0 || stdout.String() != "Configuration valide.\n" {
				t.Fatalf("code %d, sortie %q, erreur %q", code, stdout.String(), stderr.String())
			}
		})
	}
}

func TestRunValidateHelp(t *testing.T) {
	var stdout, stderr strings.Builder
	code := run([]string{"validate", "--help"}, &stdout, &stderr)
	if code != 0 || stderr.Len() != 0 || !strings.Contains(stdout.String(), "validate --config <chemin>") {
		t.Fatalf("code %d, sortie %q, erreur %q", code, stdout.String(), stderr.String())
	}
}

func TestRunValidateErrors(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "invalid.json")
	if err := os.WriteFile(path, []byte(`{"unknown":true}`), 0600); err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		args []string
		want string
	}{
		{[]string{"validate"}, "Utilisation"},
		{[]string{"validate", "--config"}, "Utilisation"},
		{[]string{"validate", "--config", ""}, "Utilisation"},
		{[]string{"validate", "--other", path}, "Utilisation"},
		{[]string{"validate", "--config", path, "extra"}, "Utilisation"},
		{[]string{"validate", "--config", filepath.Join(dir, "missing.json")}, "introuvable"},
		{[]string{"validate", "--config", path}, "option inconnue"},
	}
	for _, tt := range tests {
		var stdout, stderr strings.Builder
		code := run(tt.args, &stdout, &stderr)
		if code != 2 || stdout.Len() != 0 || !strings.Contains(stderr.String(), tt.want) {
			t.Errorf("arguments %q, code %d, sortie %q, erreur %q", tt.args, code, stdout.String(), stderr.String())
		}
	}
}

func TestRunVersion(t *testing.T) {
	var stdout, stderr strings.Builder
	code := run([]string{"--version"}, &stdout, &stderr)
	if code != 0 || stderr.Len() != 0 || stdout.String() != "watchpost "+version+"\n" {
		t.Errorf("code %d, sortie %q, erreur %q", code, stdout.String(), stderr.String())
	}
}

func TestRunInvalidArguments(t *testing.T) {
	for _, args := range [][]string{{"--unknown"}, {"inconnu"}, {"--version", "--help"}} {
		var stdout, stderr strings.Builder
		code := run(args, &stdout, &stderr)
		if code != 2 || stdout.Len() != 0 || stderr.Len() == 0 {
			t.Errorf("arguments %q, code %d, sortie %q, erreur %q",
				args, code, stdout.String(), stderr.String())
		}
	}
}
