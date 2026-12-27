package baseline

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/didierkamteu/watchpost/internal/config"
	"github.com/didierkamteu/watchpost/internal/scanner"
	"golang.org/x/sys/unix"
)

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func requireEmpty(t *testing.T, dir string) {
	t.Helper()
	names, err := os.ReadDir(dir)
	must(t, err)
	if len(names) != 0 {
		t.Fatalf("fichiers résiduels dans %q (%v)", dir, names)
	}
}

func signAndLoad(t *testing.T, path string) Baseline {
	t.Helper()
	private, public := testKeys(t)
	must(t, Sign(private, path))
	ref, err := Load(path, public)
	must(t, err)
	return ref
}

func TestCreateAndLoad(t *testing.T) {
	root, output := t.TempDir(), t.TempDir()
	path := filepath.Join(output, "reference.json")
	file := filepath.Join(root, "fichier-vide")
	link := filepath.Join(root, "lien")
	pipe := filepath.Join(root, "tube")
	must(t, os.WriteFile(file, nil, 0600))
	must(t, os.Symlink("../cible", link))
	must(t, unix.Mkfifo(pipe, 0600))
	cfg := config.Config{Directories: []string{root}}
	must(t, Create(cfg, path))
	ref := signAndLoad(t, path)
	if ref.Version != 1 || ref.Algorithm != "sha256" || ref.CreatedAt.IsZero() ||
		!validHash(ref.ScopeHash) || len(ref.Entries) != 4 {
		t.Fatalf("référence inattendue %+v", ref)
	}
	for name, kind := range map[string]string{root: "directory", file: "file", link: "symlink", pipe: "fifo"} {
		var stat unix.Stat_t
		must(t, unix.Lstat(name, &stat))
		e := ref.Entries[name]
		if e.Type != kind || *e.Mode != stat.Mode&07777 || *e.UID != stat.Uid || *e.GID != stat.Gid {
			t.Errorf("métadonnées incorrectes pour %q (%+v)", name, e)
		}
	}
	const emptyHash = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
	if got := ref.Entries[file]; got.Size == nil || *got.Size != 0 || got.SHA256 != emptyHash {
		t.Errorf("taille ou empreinte incorrecte %+v", got)
	}
	if ref.Entries[link].Target != "../cible" {
		t.Fatal("cible non conservée")
	}
	data, err := os.ReadFile(path)
	must(t, err)
	for _, field := range []string{`"size":`, `"sha256":`, `"target":`} {
		if bytes.Count(data, []byte(field)) != 1 {
			t.Errorf("champ absent ou en trop %s", field)
		}
	}
}

func TestScopeHash(t *testing.T) {
	roots := []string{"/b", "/a"}
	excluded := []string{"/b/tmp", "/a/tmp"}
	hash, err := ScopeHash(roots, excluded)
	must(t, err)
	if roots[0] != "/b" || excluded[0] != "/b/tmp" {
		t.Fatal("le calcul a modifié la configuration")
	}
	slices.Reverse(roots)
	slices.Reverse(excluded)
	same, err := ScopeHash(roots, excluded)
	must(t, err)
	if hash != same {
		t.Fatal("empreinte dépendante de l’ordre")
	}
	for _, scope := range []config.Config{
		{Directories: roots[:1], Exclude: excluded},
		{Directories: roots, Exclude: excluded[:1]},
		{Directories: excluded, Exclude: roots},
	} {
		other, err := ScopeHash(scope.Directories, scope.Exclude)
		must(t, err)
		if other == hash {
			t.Fatal("modification du périmètre ignorée")
		}
	}
}

func TestDeterministicOutput(t *testing.T) {
	a, b, output := t.TempDir(), t.TempDir(), t.TempDir()
	ignored := filepath.Join(a, "ignore")
	must(t, os.WriteFile(ignored, nil, 0600))
	cfg := config.Config{Directories: []string{b, a}, Exclude: []string{ignored, filepath.Join(b, "tmp")}}
	date := regexp.MustCompile(`"created_at": "[^"]+"`)
	var previous []byte
	for i, name := range []string{"a", "b", "c"} {
		path := filepath.Join(output, name)
		must(t, Create(cfg, path))
		data, err := os.ReadFile(path)
		must(t, err)
		if !date.Match(data) || bytes.Contains(data, []byte(ignored)) {
			t.Fatalf("date absente ou exclusion ignorée %s", data)
		}
		data = date.ReplaceAll(data, nil)
		if i > 0 && !bytes.Equal(data, previous) {
			t.Fatalf("sortie différente hors date %s", data)
		}
		previous = data
		slices.Reverse(cfg.Directories)
		slices.Reverse(cfg.Exclude)
	}
}

func TestBuildRejectsIncompleteOrDuplicate(t *testing.T) {
	e := scanner.Entry{Path: "/srv", Type: "directory"}
	for _, result := range []scanner.Result{
		{Entries: []scanner.Entry{e}, Incomplete: true},
		{Entries: []scanner.Entry{e, e}},
	} {
		if _, err := build(config.Config{Directories: []string{e.Path}}, result); err == nil {
			t.Fatalf("inventaire accepté %+v", result)
		}
	}
}

func TestInvalidUTF8(t *testing.T) {
	for _, kind := range []string{"chemin", "cible", "sortie"} {
		t.Run(kind, func(t *testing.T) {
			root, output := t.TempDir(), t.TempDir()
			out := filepath.Join(output, "ref.json")
			switch kind {
			case "chemin":
				must(t, os.WriteFile(filepath.Join(root, "nom\xff"), nil, 0600))
			case "cible":
				must(t, os.Symlink("cible\xff", filepath.Join(root, "lien")))
			case "sortie":
				out += "\xff"
			}
			err := Create(config.Config{Directories: []string{root}}, out)
			if err == nil || !strings.Contains(err.Error(), "UTF-8") || !strings.Contains(err.Error(), kind) {
				t.Fatalf("erreur UTF-8 attendue pour %s, obtenu %v", kind, err)
			}
			requireEmpty(t, output)
		})
	}
}

func TestOutputScope(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "ref.json")
	cfg := config.Config{Directories: []string{root}, Baseline: "/var/lib/watchpost/ref.json"}
	if err := Create(cfg, path); err == nil || !strings.Contains(err.Error(), "sans exclusion") {
		t.Fatalf("sortie dans le périmètre non refusée (%v)", err)
	}
	requireEmpty(t, root)
	cfg.Exclude = []string{path}
	if err := Create(cfg, path); err == nil || !strings.Contains(err.Error(), path+".sig") {
		t.Fatalf("signature dans le périmètre non refusée (%v)", err)
	}
	requireEmpty(t, root)
	cfg.Exclude = append(cfg.Exclude, path+".sig")
	must(t, Create(cfg, path))
	ref := signAndLoad(t, path)
	if _, ok := ref.Entries[path]; ok {
		t.Fatal("référence incluse dans son propre inventaire")
	}
}

func TestOutputSymlinkParent(t *testing.T) {
	output := t.TempDir()
	link := filepath.Join(t.TempDir(), "alias")
	must(t, os.Symlink(output, link))
	err := Create(config.Config{Directories: []string{t.TempDir()}}, filepath.Join(link, "ref.json"))
	if !errors.Is(err, unix.ELOOP) {
		t.Fatalf("refus du parent symbolique attendu, obtenu %v", err)
	}
	requireEmpty(t, output)
}

func TestStrictParse(t *testing.T) {
	const entry = `{"type":"directory","mode":0,"uid":0,"gid":0}`
	valid := `{"version":1,"created_at":"2026-01-01T00:00:00Z","algorithm":"sha256","scope_hash":"` +
		strings.Repeat("a", 64) + `","entries":{"/srv":` + entry + `}}`
	_, err := parse([]byte(valid))
	must(t, err)
	for _, tc := range []struct{ name, old, replacement, want string }{
		{"champ inconnu", `"version"`, `"extra":1,"version"`, "inconnu"},
		{"champ inconnu dans une entrée", `"uid"`, `"extra":1,"uid"`, "inconnu"},
		{"doublon", `"version"`, `"version":1,"version"`, "double"},
		{"doublon dans une entrée", `"mode"`, `"mode":0,"mode"`, "double"},
		{"chemin en double", entry, entry + `,"/srv":` + entry, "double"},
		{"version inconnue", `"version":1`, `"version":2`, "version"},
		{"taille de dossier", `"uid"`, `"size":0,"uid"`, "taille"},
		{"métadonnée absente", `"uid":0,`, "", "métadonnées"},
		{"empreinte absente", "directory", "file", "fichier"},
		{"cible absente", "directory", "symlink", "cible"},
		{"chemin non UTF-8", "/srv", "/srv\xff", "UTF-8"},
		{"données après le JSON", "}}}", "}}}{}", "JSON"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			data := strings.Replace(valid, tc.old, tc.replacement, 1)
			if _, err := parse([]byte(data)); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("rejet attendu pour %s, obtenu %v", tc.name, err)
			}
		})
	}
}

func TestPublicationFailure(t *testing.T) {
	dir := t.TempDir()
	out := filepath.Join(dir, "ref.json")
	// Provoquer une erreur d’encodage après la création du fichier anonyme.
	if err := publish(out, Baseline{Algorithm: "\xff"}); err == nil {
		t.Fatal("écriture invalide acceptée")
	}
	requireEmpty(t, dir)
	must(t, os.Symlink("cible-absente", out))
	if err := Create(config.Config{Directories: []string{t.TempDir()}}, out); !errors.Is(err, os.ErrExist) {
		t.Fatalf("refus du lien existant attendu, obtenu %v", err)
	}
	if target, err := os.Readlink(out); err != nil || target != "cible-absente" {
		t.Fatalf("lien remplacé (%q, %v)", target, err)
	}
}

func TestDirectorySyncFailureAfterPublication(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ref.json")
	cfg := config.Config{Directories: []string{t.TempDir()}}
	ref, err := build(cfg, scanner.Scan(cfg.Directories, cfg.Exclude))
	must(t, err)

	err = publishWithDirSync(path, ref, func(fd int) error {
		flags, err := unix.FcntlInt(uintptr(fd), unix.F_GETFL, 0)
		must(t, err)
		if flags&unix.O_DIRECTORY == 0 || flags&unix.O_PATH != 0 || flags&unix.O_ACCMODE != unix.O_RDONLY {
			t.Fatalf("descripteur du répertoire incorrect (%#x)", flags)
		}
		// Le nom doit déjà être visible dans le répertoire à synchroniser.
		var stat unix.Stat_t
		must(t, unix.Fstatat(fd, filepath.Base(path), &stat, unix.AT_SYMLINK_NOFOLLOW))
		return unix.EIO
	})
	if !errors.Is(err, unix.EIO) || !strings.Contains(err.Error(), "publiée") ||
		!strings.Contains(err.Error(), "durabilité n’est pas garantie") {
		t.Fatalf("erreur de durabilité attendue, obtenu %v", err)
	}
	got := signAndLoad(t, path)
	if got.ScopeHash != ref.ScopeHash {
		t.Fatal("la référence publiée ne correspond pas au périmètre attendu")
	}
}

func TestConcurrentPublication(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "ref.json")
	cfg := config.Config{Directories: []string{t.TempDir()}}
	errs := make(chan error, 2)
	for range 2 {
		go func() { errs <- Create(cfg, path) }()
	}
	first, second := <-errs, <-errs
	if first != nil {
		first, second = second, first
	}
	if first != nil || !errors.Is(second, os.ErrExist) {
		t.Fatalf("une seule publication attendue (%v, %v)", first, second)
	}
	files, err := os.ReadDir(dir)
	must(t, err)
	if len(files) != 1 {
		t.Fatalf("fichier résiduel après publication %v", files)
	}
	signAndLoad(t, path)
}
