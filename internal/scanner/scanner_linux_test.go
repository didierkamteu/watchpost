package scanner

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func checkPaths(t *testing.T, result Result, want ...string) {
	t.Helper()
	var got []string
	for _, entry := range result.Entries {
		got = append(got, entry.Path)
	}
	if !slices.Equal(got, want) {
		t.Fatalf("chemins obtenus %q, attendus %q, erreurs %v", got, want, result.Errors)
	}
}

func TestScanMetadataAndOrder(t *testing.T) {
	base := t.TempDir()
	a, z := filepath.Join(base, "a"), filepath.Join(base, "z")
	dir := filepath.Join(a, "sous-dossier")
	file := filepath.Join(dir, "texte")
	must(t, os.MkdirAll(dir, 0750))
	must(t, os.Mkdir(z, 0750))
	must(t, os.WriteFile(file, []byte("texte"), 0640))
	must(t, os.Chmod(file, 0640))
	must(t, os.Chmod(dir, os.ModeSticky|0750))
	first := Scan([]string{z, a}, nil)
	if first.Incomplete || len(first.Errors) != 0 {
		t.Fatalf("parcours incomplet %v", first.Errors)
	}
	checkPaths(t, first, a, dir, file, z)
	if got := first.Entries[1]; got.Type != "directory" || got.Mode != 01750 {
		t.Fatalf("métadonnées du répertoire incorrectes %+v", got)
	}
	var stat unix.Stat_t
	must(t, unix.Stat(file, &stat))
	want := Entry{
		Path: file, Type: "file", Mode: 0640, UID: stat.Uid, GID: stat.Gid, Size: 5,
		SHA256: "a41a6138807bea7e591acbae98d154f61ba83164c7186cd7717f79073c3144c7",
	}
	if got := first.Entries[2]; got != want {
		t.Fatalf("entrée obtenue %+v, attendue %+v", got, want)
	}
	second := Scan([]string{a, z}, nil)
	if second.Incomplete || !slices.Equal(first.Entries, second.Entries) {
		t.Fatalf("inventaire différent après inversion des racines %+v", second)
	}
}

func TestScanExclusions(t *testing.T) {
	root := t.TempDir()
	cache := filepath.Join(root, "cache")
	file := filepath.Join(root, "texte")
	kept := filepath.Join(root, "cache-old")
	must(t, os.MkdirAll(filepath.Join(cache, "sous-dossier"), 0700))
	must(t, os.WriteFile(file, nil, 0600))
	must(t, os.WriteFile(kept, nil, 0600))
	must(t, os.Chmod(cache, 0))
	defer os.Chmod(cache, 0700)
	result := Scan([]string{root}, []string{cache, file})
	if result.Incomplete || len(result.Errors) != 0 {
		t.Fatalf("erreur malgré les exclusions %v", result.Errors)
	}
	checkPaths(t, result, root, kept)
}

func TestScanSymlinks(t *testing.T) {
	root, outside := t.TempDir(), t.TempDir()
	must(t, os.WriteFile(filepath.Join(outside, "externe"), nil, 0600))
	loop := filepath.Join(root, "boucle")
	out := filepath.Join(root, "sortie")
	broken := filepath.Join(root, "absent")
	longTarget := strings.Repeat("x", 128)
	must(t, os.Symlink(".", loop))
	must(t, os.Symlink(outside, out))
	must(t, os.Symlink(longTarget, broken))
	result := Scan([]string{root}, nil)
	if result.Incomplete || len(result.Errors) != 0 {
		t.Fatalf("erreur sur les liens %v", result.Errors)
	}
	checkPaths(t, result, root, broken, loop, out)
	for i, target := range []string{longTarget, ".", outside} {
		got := result.Entries[i+1]
		if got.Type != "symlink" || got.Target != target || got.Size != int64(len(target)) || got.SHA256 != "" {
			t.Errorf("lien incorrect %+v, cible attendue %q", got, target)
		}
	}
}

func TestScanRejectsSymlinkRootsAndParents(t *testing.T) {
	base := t.TempDir()
	real := filepath.Join(base, "reel")
	link := filepath.Join(base, "lien")
	must(t, os.MkdirAll(filepath.Join(real, "dossier"), 0700))
	must(t, os.Symlink(real, link))
	child := filepath.Join(link, "dossier")
	result := Scan([]string{child, link, real}, nil)
	checkPaths(t, result, real, filepath.Join(real, "dossier"))
	if !result.Incomplete || len(result.Errors) != 2 {
		t.Fatalf("deux refus attendus, obtenu %+v", result)
	}
	for i, path := range []string{link, child} {
		if err := result.Errors[i]; err.Path != path || !errors.Is(err, unix.ELOOP) {
			t.Errorf("refus de lien attendu pour %q, obtenu %v", path, err)
		}
	}
}

func TestScanFIFO(t *testing.T) {
	root := t.TempDir()
	pipe := filepath.Join(root, "tube")
	must(t, unix.Mkfifo(pipe, 0600))
	done := make(chan Result, 1)
	go func() { done <- Scan([]string{root}, nil) }()
	select {
	case result := <-done:
		checkPaths(t, result, root, pipe)
		if result.Incomplete || result.Entries[1].Type != "fifo" {
			t.Fatalf("tube mal identifié %+v", result)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("parcours bloqué sur un tube sans écrivain")
	}
}

func TestScanSocket(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "socket")
	// Seule l’entrée du système de fichiers est nécessaire au parcours.
	must(t, unix.Mknod(path, unix.S_IFSOCK|0600, 0))
	result := Scan([]string{root}, nil)
	checkPaths(t, result, root, path)
	if result.Incomplete || result.Entries[1].Type != "socket" {
		t.Fatalf("socket mal identifié %+v", result)
	}
}

func TestEntryTypeDevices(t *testing.T) {
	for mode, want := range map[uint32]string{
		unix.S_IFBLK: "block_device",
		unix.S_IFCHR: "char_device",
		0:            "unknown",
	} {
		if got := entryType(mode | 0600); got != want {
			t.Errorf("type obtenu %q, attendu %q", got, want)
		}
	}
}

func TestScanMissingRoot(t *testing.T) {
	base := t.TempDir()
	missing := filepath.Join(base, "absente")
	kept := filepath.Join(base, "presente")
	must(t, os.Mkdir(kept, 0700))

	result := Scan([]string{missing, kept}, nil)
	checkPaths(t, result, kept)
	if !result.Incomplete || len(result.Errors) != 1 {
		t.Fatalf("une erreur de racine attendue, obtenu %+v", result)
	}
	if err := result.Errors[0]; err.Path != missing || !errors.Is(err, unix.ENOENT) {
		t.Fatalf("racine absente attendue pour %q, obtenu %v", missing, err)
	}
}

func TestWalkDisappearedEntry(t *testing.T) {
	root := t.TempDir()
	removed := filepath.Join(root, "a-disparu")
	kept := filepath.Join(root, "b-present")
	must(t, os.WriteFile(removed, nil, 0600))
	must(t, os.Mkdir(kept, 0700))
	dir, err := os.Open(root)
	must(t, err)
	defer dir.Close()

	// Supprimer l’entrée entre l’énumération et son ouverture, sans course.
	fd := int(dir.Fd())
	s := scanner{root: root, rootFD: fd}
	names := s.inspect(fd, root, ".")
	slices.Sort(names)
	if !slices.Equal(names, []string{"a-disparu", "b-present"}) {
		t.Fatalf("énumération inattendue %q", names)
	}
	must(t, os.Remove(removed))
	for _, name := range names {
		s.walk(name)
	}
	checkPaths(t, s.Result, root, kept)
	if s.Incomplete || len(s.Errors) != 0 {
		t.Fatalf("la disparition de l’entrée a produit une erreur %+v", s.Result)
	}
}

func TestScanFileWithoutReadPermission(t *testing.T) {
	root := t.TempDir()
	file := filepath.Join(root, "a-prive")
	kept := filepath.Join(root, "b-lisible")
	must(t, os.WriteFile(file, []byte("texte"), 0))
	must(t, os.WriteFile(kept, nil, 0600))
	if unix.Access(file, unix.R_OK) == nil {
		t.Skip("le compte peut lire un fichier de mode 0000")
	}
	result := Scan([]string{root}, nil)
	checkPaths(t, result, root, file, kept)
	if !result.Incomplete || len(result.Errors) != 1 || result.Errors[0].Path != file ||
		!errors.Is(result.Errors[0], os.ErrPermission) {
		t.Fatalf("refus de lecture attendu pour %q, obtenu %+v", file, result)
	}
	if entry := result.Entries[1]; entry.Mode != 0 || entry.Size != 5 || entry.Type != "file" || entry.SHA256 != "" {
		t.Fatalf("métadonnées incorrectes %+v", entry)
	}
	if result.Entries[2].SHA256 == "" {
		t.Fatal("empreinte absente pour le fichier lisible")
	}
}

func TestScanAccessDenied(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "a-prive")
	kept := filepath.Join(root, "b-lisible")
	must(t, os.Mkdir(dir, 0700))
	must(t, os.WriteFile(filepath.Join(dir, "secret"), nil, 0600))
	must(t, os.WriteFile(kept, nil, 0600))
	must(t, os.Chmod(dir, 0))
	defer os.Chmod(dir, 0700)
	if unix.Access(dir, unix.R_OK) == nil {
		t.Skip("le compte peut lire un répertoire de mode 0000")
	}
	result := Scan([]string{root}, nil)
	checkPaths(t, result, root, dir, kept)
	if !result.Incomplete || len(result.Errors) != 1 {
		t.Fatalf("un refus attendu, obtenu %+v", result)
	}
	if err := result.Errors[0]; err.Path != dir || !errors.Is(err, os.ErrPermission) {
		t.Errorf("accès refusé attendu pour %q, obtenu %v", dir, err)
	}
}
