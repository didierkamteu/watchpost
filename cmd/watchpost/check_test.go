package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/didierkamteu/watchpost/internal/baseline"
	"github.com/didierkamteu/watchpost/internal/config"
	"golang.org/x/sys/unix"
)

type checkFixture struct {
	root, config, reference, public string
}

func mustCheck(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func newCheckFixture(t *testing.T) checkFixture {
	t.Helper()
	dir := t.TempDir()
	f := checkFixture{
		root: filepath.Join(dir, "racine"), config: filepath.Join(dir, "config.json"),
		reference: filepath.Join(dir, "ref.json"), public: filepath.Join(dir, "public.key"),
	}
	mustCheck(t, os.MkdirAll(filepath.Join(f.root, "dossier"), 0700))
	mustCheck(t, os.WriteFile(filepath.Join(f.root, "dossier", "texte"), []byte("abc"), 0600))
	mustCheck(t, os.WriteFile(filepath.Join(f.root, "fichier"), []byte("abc"), 0600))
	mustCheck(t, os.Symlink("fichier", filepath.Join(f.root, "lien")))
	data := fmt.Sprintf(`{"directories":[%q],"baseline":%q,"public_key":%q}`, f.root, f.reference, f.public)
	mustCheck(t, os.WriteFile(f.config, []byte(data), 0600))
	cfg, err := config.Load(f.config)
	mustCheck(t, err)
	mustCheck(t, baseline.GenerateKeys(dir))
	mustCheck(t, baseline.Create(cfg, f.reference))
	mustCheck(t, baseline.Sign(filepath.Join(dir, "private.key"), f.reference))
	return f
}

func (f checkFixture) check(t *testing.T, wantCode int) (string, string) {
	t.Helper()
	var stdout, stderr strings.Builder
	code := run([]string{"check", "--config", f.config}, &stdout, &stderr)
	if code != wantCode {
		t.Fatalf("code %d, attendu %d, sortie %q, erreur %q", code, wantCode, stdout.String(), stderr.String())
	}
	return stdout.String(), stderr.String()
}

func TestCheckConform(t *testing.T) {
	f := newCheckFixture(t)
	out, diagnostic := f.check(t, 0)
	if out != "Vérification conforme.\n" || diagnostic != "" {
		t.Fatalf("sortie %q, erreur %q", out, diagnostic)
	}
}

func TestCheckDifferences(t *testing.T) {
	f := newCheckFixture(t)
	name := filepath.Join(f.root, "a\n\r\t\x1b[31m\u202e")
	deleted := filepath.Join(f.root, "dossier", "texte")
	changed := filepath.Join(f.root, "fichier")
	link := filepath.Join(f.root, "lien")
	mustCheck(t, os.Remove(link))
	mustCheck(t, os.Symlink("absent", link))
	mustCheck(t, os.WriteFile(changed, []byte("xyz"), 0600))
	mustCheck(t, os.Chmod(changed, 0644))
	mustCheck(t, os.Remove(deleted))
	mustCheck(t, os.WriteFile(name, nil, 0600))
	want := fmt.Sprintf("%q  créée\n%q  supprimée\n%q  modifiée (contenu, mode)\n%q  modifiée (cible)\n",
		name, deleted, changed, link)
	for range 3 {
		out, diagnostic := f.check(t, 1)
		if out != want || diagnostic != "" || strings.ContainsAny(out, "\r\t\x1b\u202e") {
			t.Fatalf("sortie %q, attendue %q, erreur %q", out, want, diagnostic)
		}
	}
}

func TestCheckTypeChange(t *testing.T) {
	f := newCheckFixture(t)
	path := filepath.Join(f.root, "fichier")
	mustCheck(t, os.Remove(path))
	mustCheck(t, unix.Mkfifo(path, 0600))
	out, _ := f.check(t, 1)
	if out != fmt.Sprintf("%q  modifiée (type)\n", path) {
		t.Fatalf("changement de type mal identifié %q", out)
	}
}

func TestCheckIncompleteWithDifferences(t *testing.T) {
	f := newCheckFixture(t)
	dir := filepath.Join(f.root, "dossier")
	file := filepath.Join(f.root, "fichier")
	created := filepath.Join(f.root, "nouveau")
	mustCheck(t, os.Chmod(dir, 0))
	defer os.Chmod(dir, 0700)
	mustCheck(t, os.Chmod(file, 0))
	if unix.Access(dir, unix.R_OK) == nil || unix.Access(file, unix.R_OK) == nil {
		t.Skip("le compte peut lire les entrées de mode 0000")
	}
	mustCheck(t, os.WriteFile(created, nil, 0600))
	out, diagnostic := f.check(t, 2)
	want := fmt.Sprintf("%q  non vérifiée\n%q  non vérifiée\n%q  non vérifiée\n%q  créée\n",
		dir, filepath.Join(dir, "texte"), file, created)
	if out != want || !strings.Contains(diagnostic, "incomplète") {
		t.Fatalf("sortie %q, attendue %q, erreur %q", out, want, diagnostic)
	}
}

func TestCheckMissingRoot(t *testing.T) {
	f := newCheckFixture(t)
	mustCheck(t, os.Rename(f.root, f.root+"-deplacee"))
	out, diagnostic := f.check(t, 2)
	if strings.Count(out, "non vérifiée") != 5 || strings.Contains(out, "supprimée") || diagnostic == "" {
		t.Fatalf("racine absente mal traitée (%q, %q)", out, diagnostic)
	}
}

func TestCheckRefusesInvalidReference(t *testing.T) {
	for _, name := range []string{"altération", "signature absente", "autre clé", "périmètre"} {
		t.Run(name, func(t *testing.T) {
			f := newCheckFixture(t)
			want := "signature"
			switch name {
			case "altération":
				data, err := os.ReadFile(f.reference)
				mustCheck(t, err)
				mustCheck(t, os.WriteFile(f.reference, append(data, '\n'), 0600))
			case "signature absente":
				mustCheck(t, os.Remove(f.reference+".sig"))
			case "autre clé":
				dir := t.TempDir()
				mustCheck(t, baseline.GenerateKeys(dir))
				key, err := os.ReadFile(filepath.Join(dir, "public.key"))
				mustCheck(t, err)
				mustCheck(t, os.WriteFile(f.public, key, 0644))
			case "périmètre":
				// L’exclusion change le périmètre sans modifier la référence signée.
				data, err := os.ReadFile(f.config)
				mustCheck(t, err)
				updated := strings.Replace(string(data), "{", `{"exclude":["/absent"],`, 1)
				mustCheck(t, os.WriteFile(f.config, []byte(updated), 0600))
				want = "scope_hash"
			}
			mustCheck(t, os.Remove(filepath.Join(f.root, "fichier")))
			out, diagnostic := f.check(t, 3)
			if out != "" || !strings.Contains(diagnostic, want) {
				t.Fatalf("sortie %q, erreur %q, texte attendu %q", out, diagnostic, want)
			}
		})
	}
}

func TestCheckUsageAndConfigError(t *testing.T) {
	var out, diagnostic strings.Builder
	if code := run([]string{"check", "--help"}, &out, &diagnostic); code != 0 ||
		!strings.Contains(out.String(), "check --config") || diagnostic.Len() != 0 {
		t.Fatalf("aide incorrecte (%d, %q, %q)", code, out.String(), diagnostic.String())
	}
	for _, args := range [][]string{
		{"check"}, {"check", "--config", ""}, {"check", "--other", "a"},
		{"check", "--config", "a", "--no-verify"},
		{"check", "--config", filepath.Join(t.TempDir(), "absent\n\x1b")},
	} {
		out.Reset()
		diagnostic.Reset()
		if code := run(args, &out, &diagnostic); code != 2 || out.Len() != 0 ||
			diagnostic.Len() == 0 || strings.ContainsAny(diagnostic.String(), "\x1b\r") {
			t.Errorf("arguments %q, code %d, sortie %q, erreur %q", args, code, out.String(), diagnostic.String())
		}
	}
}
