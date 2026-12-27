package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/didierkamteu/watchpost/internal/baseline"
)

func TestRunHelp(t *testing.T) {
	for _, args := range [][]string{nil, {"--help"}, {"-h"}} {
		var stdout, stderr strings.Builder
		code := run(args, &stdout, &stderr)
		if code != 0 || stderr.Len() != 0 {
			t.Fatalf("arguments %q, code %d, erreur %q", args, code, stderr.String())
		}
		for _, want := range []string{"watchpost", "--help", "--version", "validate --config <chemin>", "baseline --config <chemin> --out <fichier>", "keygen --out", "sign --key", "check --config <chemin>"} {
			if !strings.Contains(stdout.String(), want) {
				t.Errorf("arguments %q, texte absent de l’aide %q", args, want)
			}
		}
	}
}

func TestRunBaseline(t *testing.T) {
	dir := t.TempDir()
	cfg := filepath.Join(dir, "config.json")
	out := filepath.Join(dir, "ref.json")
	data := fmt.Sprintf(`{"directories":[%q],"baseline":"/ref.json","public_key":"/key"}`, t.TempDir())
	if err := os.WriteFile(cfg, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	var stdout, stderr strings.Builder
	code := run([]string{"baseline", "--config", cfg, "--out", out}, &stdout, &stderr)
	if code != 0 || stderr.Len() != 0 || !strings.Contains(stdout.String(), out) {
		t.Fatalf("code %d, sortie %q, erreur %q", code, stdout.String(), stderr.String())
	}
	keys := filepath.Join(dir, "keys")
	private := filepath.Join(keys, "private.key")
	public := filepath.Join(keys, "public.key")
	for _, args := range [][]string{{"keygen", "--out", keys}, {"sign", "--key", private, out}} {
		stdout.Reset()
		if code := run(args, &stdout, &stderr); code != 0 || stderr.Len() != 0 || stdout.Len() == 0 {
			t.Fatalf("arguments %q, code %d, erreur %q", args, code, stderr.String())
		}
	}
	if _, err := baseline.Load(out, public); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	stdout.Reset()
	code = run([]string{"baseline", "--out", out, "--config", cfg}, &stdout, &stderr)
	if code != 2 || stdout.Len() != 0 || !strings.Contains(stderr.String(), "existe déjà") {
		t.Fatalf("écrasement non refusé (%d, %q)", code, stderr.String())
	}
	if after, err := os.ReadFile(out); err != nil || string(after) != string(before) {
		t.Fatalf("référence existante altérée (%v)", err)
	}
}

func TestSigningCommands(t *testing.T) {
	for _, command := range []string{"keygen", "sign"} {
		var stdout, stderr strings.Builder
		if code := run([]string{command, "--help"}, &stdout, &stderr); code != 0 || !strings.Contains(stdout.String(), command) || stderr.Len() != 0 {
			t.Errorf("aide incorrecte pour %s", command)
		}
	}
	dir := t.TempDir()
	for _, args := range [][]string{
		{"keygen"}, {"keygen", "--out", ""}, {"keygen", "--out", filepath.Join(dir, "absent", "keys")},
		{"sign"}, {"sign", "--key", "private.key"}, {"sign", "--key", "private.key", filepath.Join(dir, "absent")},
		{"sign", "--key", "private.key", "ref.json", "--no-verify"},
	} {
		var stdout, stderr strings.Builder
		if code := run(args, &stdout, &stderr); code != 2 || stdout.Len() != 0 || stderr.Len() == 0 {
			t.Errorf("arguments %q, code %d, erreur %q", args, code, stderr.String())
		}
	}
}

func TestRunBaselineIncomplete(t *testing.T) {
	dir := t.TempDir()
	cfg := filepath.Join(dir, "config.json")
	out := filepath.Join(dir, "ref.json")
	a, b := filepath.Join(dir, "absent-a"), filepath.Join(dir, "absent-b")
	data := fmt.Sprintf(`{"directories":[%q,%q,%q],"baseline":"/ref.json","public_key":"/key"}`, b, t.TempDir(), a)
	if err := os.WriteFile(cfg, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	var stdout, stderr strings.Builder
	code := run([]string{"baseline", "--config", cfg, "--out", out}, &stdout, &stderr)
	if code != 2 || stdout.Len() != 0 {
		t.Fatalf("code %d, sortie %q", code, stdout.String())
	}
	for _, want := range []string{"parcours incomplet", a, b} {
		if !strings.Contains(stderr.String(), want) {
			t.Errorf("texte absent %q dans %q", want, stderr.String())
		}
	}
	if _, err := os.Lstat(out); !os.IsNotExist(err) {
		t.Fatalf("référence inattendue (%v)", err)
	}
}

func TestRunBaselineUsage(t *testing.T) {
	for _, args := range [][]string{
		{"baseline"}, {"baseline", "--help"}, {"baseline", "--config", "config.json"},
		{"baseline", "--out", "ref.json"}, {"baseline", "--config", "a", "--config", "b"},
		{"baseline", "--config", "a", "--unknown", "b"},
	} {
		var stdout, stderr strings.Builder
		code := run(args, &stdout, &stderr)
		if len(args) == 2 && args[1] == "--help" {
			if code != 0 || !strings.Contains(stdout.String(), "--out") || stderr.Len() != 0 {
				t.Errorf("aide incorrecte (%d, %q, %q)", code, stdout.String(), stderr.String())
			}
		} else if code != 2 || stdout.Len() != 0 || !strings.Contains(stderr.String(), "Utilisation") {
			t.Errorf("arguments %q, code %d, erreur %q", args, code, stderr.String())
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
