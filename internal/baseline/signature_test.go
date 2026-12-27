package baseline

import (
	"bytes"
	"crypto/ed25519"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/didierkamteu/watchpost/internal/config"
	"golang.org/x/sys/unix"
)

func testKeys(t *testing.T) (string, string) {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "keys")
	must(t, GenerateKeys(dir))
	return filepath.Join(dir, "private.key"), filepath.Join(dir, "public.key")
}

func testReference(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "ref.json")
	must(t, Create(config.Config{Directories: []string{t.TempDir()}}, path))
	return path
}

func TestSignExactBytesOpenSSL(t *testing.T) {
	private, public := testKeys(t)
	path := testReference(t)
	data, err := os.ReadFile(path)
	must(t, err)
	// Des espaces et fins de ligne distinguent les octets signés d’un réencodage.
	data = append(data, ' ', '\r', '\n')
	must(t, os.WriteFile(path, data, 0600))
	must(t, Sign(private, path))
	_, err = Load(path, public)
	must(t, err)
	after, err := os.ReadFile(path)
	must(t, err)
	if !bytes.Equal(data, after) {
		t.Fatal("la signature a modifié la référence")
	}
	for name, mode := range map[string]os.FileMode{private: 0600, public: 0644, path + ".sig": 0644} {
		info, err := os.Stat(name)
		must(t, err)
		if info.Mode().Perm() != mode {
			t.Errorf("mode de %q obtenu %04o, attendu %04o", name, info.Mode().Perm(), mode)
		}
	}
	derived, err := exec.Command("openssl", "pkey", "-in", private, "-pubout").Output()
	must(t, err)
	key, err := os.ReadFile(public)
	must(t, err)
	if !bytes.Equal(key, derived) {
		t.Fatal("clé publique différente de celle dérivée par OpenSSL")
	}
	cmd := exec.Command("openssl", "pkeyutl", "-verify", "-rawin", "-pubin", "-inkey", public,
		"-in", path, "-sigfile", path+".sig")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("échec de la vérification OpenSSL (%v) %s", err, out)
	}
}

func TestLoadRejectsInvalidSignature(t *testing.T) {
	private, public := testKeys(t)
	for _, name := range []string{"octet modifié", "absente", "tronquée", "autre clé", "octet supplémentaire"} {
		t.Run(name, func(t *testing.T) {
			path := testReference(t)
			must(t, Sign(private, path))
			sig := path + ".sig"
			switch name {
			case "octet modifié":
				data, err := os.ReadFile(path)
				must(t, err)
				data[1] = ' ' // Le JSON reste valide.
				must(t, os.WriteFile(path, data, 0600))
			case "absente":
				must(t, os.Remove(sig))
			case "tronquée":
				must(t, os.Truncate(sig, ed25519.SignatureSize-1))
			case "autre clé":
				other, _ := testKeys(t)
				must(t, os.Remove(sig))
				must(t, Sign(other, path))
			case "octet supplémentaire":
				must(t, os.Truncate(sig, ed25519.SignatureSize+1))
			}
			got, err := Load(path, public)
			if err == nil || !strings.Contains(err.Error(), "signature") || got.Entries != nil {
				t.Fatalf("signature non rejetée (%v)", err)
			}
			if name == "absente" && !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("cause de l’absence perdue (%v)", err)
			}
		})
	}
}

func TestValidationOrder(t *testing.T) {
	private, public := testKeys(t)
	path := testReference(t)
	invalid := []byte(`{"version":42}`)
	must(t, os.WriteFile(path, invalid, 0600))
	if err := Sign(private, path); err == nil || !strings.Contains(err.Error(), "version") {
		t.Fatalf("référence invalide non refusée avant signature (%v)", err)
	}
	if _, err := os.Lstat(path + ".sig"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("signature inattendue (%v)", err)
	}
	must(t, os.WriteFile(path+".sig", make([]byte, ed25519.SignatureSize), 0600))
	if _, err := Load(path, public); err == nil || !strings.Contains(err.Error(), "signature") {
		t.Fatalf("la vérification doit précéder l’analyse JSON (%v)", err)
	}
	key, err := readPrivateKey(private)
	must(t, err)
	must(t, os.WriteFile(path+".sig", ed25519.Sign(key, invalid), 0600))
	if _, err := Load(path, public); err == nil || !strings.Contains(err.Error(), "version") {
		t.Fatalf("version non vérifiée après authentification (%v)", err)
	}
}

func TestKeyPermissions(t *testing.T) {
	private, public := testKeys(t)
	path := testReference(t)
	for _, mode := range []os.FileMode{0640, 0604, 0666} {
		must(t, os.Chmod(private, mode))
		if err := Sign(private, path); err == nil || !strings.Contains(err.Error(), "permissions") {
			t.Fatalf("clé privée de mode %04o non refusée (%v)", mode, err)
		}
	}
	must(t, os.Chmod(private, 0400))
	must(t, Sign(private, path))
	for _, mode := range []os.FileMode{0664, 0646, 0666} {
		must(t, os.Chmod(public, mode))
		if _, err := Load(path, public); err == nil || !strings.Contains(err.Error(), "permissions") {
			t.Fatalf("clé publique de mode %04o non refusée (%v)", mode, err)
		}
	}
	must(t, os.Chmod(public, 0644))
	_, err := Load(path, public)
	must(t, err)
}

func TestNoKeyOrSignatureOverwrite(t *testing.T) {
	for _, name := range []string{"private.key", "public.key"} {
		dir := t.TempDir()
		existing := filepath.Join(dir, name)
		must(t, os.WriteFile(existing, []byte("conserver"), 0600))
		if err := GenerateKeys(dir); !errors.Is(err, os.ErrExist) {
			t.Fatalf("refus de la clé existante attendu (%v)", err)
		}
		files, err := os.ReadDir(dir)
		must(t, err)
		data, err := os.ReadFile(existing)
		must(t, err)
		if len(files) != 1 || string(data) != "conserver" {
			t.Fatalf("dossier modifié malgré la présence de %s", name)
		}
	}
	private, public := testKeys(t)
	other, _ := testKeys(t)
	path := testReference(t)
	must(t, Sign(private, path))
	if err := Sign(other, path); !errors.Is(err, os.ErrExist) {
		t.Fatalf("refus de la signature existante attendu (%v)", err)
	}
	_, err := Load(path, public)
	must(t, err)
}

func TestRejectedKeyFiles(t *testing.T) {
	private, public := testKeys(t)
	if _, err := readPrivateKey(public); err == nil {
		t.Fatal("clé publique acceptée comme clé privée")
	}
	if _, err := readPublicKey(private); err == nil {
		t.Fatal("clé privée acceptée comme clé publique")
	}
	link := filepath.Join(t.TempDir(), "lien")
	must(t, os.Symlink(private, link))
	if _, err := readPrivateKey(link); !errors.Is(err, unix.ELOOP) {
		t.Fatalf("lien vers une clé accepté (%v)", err)
	}
	data, err := os.ReadFile(public)
	must(t, err)
	must(t, os.WriteFile(public, append(data, data...), 0600))
	if _, err := readPublicKey(public); err == nil {
		t.Fatal("deux blocs PEM acceptés")
	}
}
