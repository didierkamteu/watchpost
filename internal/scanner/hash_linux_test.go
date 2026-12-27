package scanner

import (
	"bytes"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

const emptySHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"

func TestScanEmptyFile(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "vide")
	must(t, os.WriteFile(path, nil, 0600))
	result := Scan([]string{root}, nil)
	checkPaths(t, result, root, path)
	if result.Incomplete || result.Entries[0].SHA256 != "" || result.Entries[1].SHA256 != emptySHA256 {
		t.Fatalf("empreinte incorrecte pour le fichier vide %+v", result)
	}
}

func TestScanLargeFileSHA256Sum(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "volume")
	file, err := os.Create(path)
	must(t, err)
	block := bytes.Repeat([]byte("0123456789abcdef"), 4096)
	for i := range 256 {
		block[0] = byte(i)
		_, err = file.Write(block)
		must(t, err)
	}
	_, err = file.WriteString("fin")
	must(t, err)
	must(t, file.Close())

	out, err := exec.Command("sha256sum", "--", path).Output()
	must(t, err)
	want := strings.Fields(string(out))[0]
	result := Scan([]string{root}, nil)
	checkPaths(t, result, root, path)
	got := result.Entries[1]
	if result.Incomplete || got.Size != 16*1024*1024+3 || got.SHA256 != want {
		t.Fatalf("empreinte sha256sum attendue %s, obtenu %+v", want, result)
	}
	t.Logf("empreinte identique à sha256sum pour %d octets (%s)", got.Size, got.SHA256)
}

func TestHashSubstitutionBeforeOpen(t *testing.T) {
	for _, kind := range []string{"lien", "tube"} {
		t.Run(kind, func(t *testing.T) {
			root := t.TempDir()
			path := filepath.Join(root, "fichier")
			must(t, os.WriteFile(path, []byte("origine"), 0600))
			dir, err := os.Open(root)
			must(t, err)
			defer dir.Close()
			procFD, err := openProcFD()
			must(t, err)
			defer unix.Close(procFD)
			s := scanner{rootFD: int(dir.Fd()), procFD: procFD}
			fd, err := s.openPath("fichier")
			must(t, err)
			defer unix.Close(fd)
			var stat unix.Stat_t
			must(t, unix.Fstat(fd, &stat))
			var content bytes.Buffer
			s.readAt = func(fd int, buf []byte, offset int64) (int, error) {
				n, err := unix.Pread(fd, buf, offset)
				if n > 0 {
					content.Write(buf[:n])
				}
				return n, err
			}

			// Remplacer le nom après l’identification, avant l’ouverture en lecture.
			must(t, os.Remove(path))
			if kind == "lien" {
				target := filepath.Join(t.TempDir(), "externe")
				must(t, os.WriteFile(target, []byte("externe"), 0600))
				must(t, os.Symlink(target, path))
			} else {
				must(t, unix.Mkfifo(path, 0600))
			}
			done := make(chan error, 1)
			go func() {
				digest, err := s.hashFile(fd, "fichier", &stat)
				if digest != "" {
					err = errors.New("empreinte conservée après substitution")
				}
				done <- err
			}()
			select {
			case err := <-done:
				if !errors.Is(err, errReplaced) || content.String() != "origine" {
					t.Fatalf("contenu lu %q, erreur de substitution attendue, obtenu %v", content.String(), err)
				}
			case <-time.After(3 * time.Second):
				t.Fatal("ouverture bloquée après substitution")
			}
		})
	}
}

func TestUnchanged(t *testing.T) {
	var before unix.Stat_t
	if !unchanged(before, before) {
		t.Fatal("état identique signalé comme modifié")
	}
	for field, after := range map[string]unix.Stat_t{
		"taille": {Size: 1},
		"mtime":  {Mtim: unix.Timespec{Nsec: 1}},
		"ctime":  {Ctim: unix.Timespec{Nsec: 1}},
	} {
		if unchanged(before, after) {
			t.Errorf("changement de %s ignoré", field)
		}
	}
}

func TestScanRetriesChangedFile(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "fichier")
	var s scanner
	must(t, os.WriteFile(path, make([]byte, len(s.buffer)+1), 0600))
	attempts := 0
	s.readAt = func(fd int, buf []byte, offset int64) (int, error) {
		n, err := unix.Pread(fd, buf, offset)
		if offset == 0 {
			attempts++
			if attempts == 1 {
				// Le fichier est tronqué entre deux lectures du premier essai.
				must(t, os.WriteFile(path, []byte("texte"), 0600))
				must(t, os.Chmod(path, 0640))
			}
		}
		return n, err
	}
	result := s.scan([]string{root}, nil)
	checkPaths(t, result, root, path)
	got := result.Entries[1]
	if result.Incomplete || attempts != 2 || got.Mode != 0640 || got.Size != 5 ||
		got.SHA256 != "a41a6138807bea7e591acbae98d154f61ba83164c7186cd7717f79073c3144c7" {
		t.Fatalf("résultat après %d tentatives %+v", attempts, result)
	}
}

func TestScanUnstableFile(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "a-instable")
	kept := filepath.Join(root, "b-vide")
	var s scanner
	must(t, os.WriteFile(path, make([]byte, len(s.buffer)+1), 0600))
	must(t, os.WriteFile(kept, nil, 0600))
	writer, err := os.OpenFile(path, os.O_WRONLY, 0)
	must(t, err)
	defer writer.Close()
	attempts := 0
	s.readAt = func(fd int, buf []byte, offset int64) (int, error) {
		n, err := unix.Pread(fd, buf, offset)
		if offset == 0 {
			// Conserver la taille et imposer un mtime différent à chaque essai.
			attempts++
			_, writeErr := writer.WriteAt([]byte{byte(attempts)}, 0)
			must(t, writeErr)
			stamp := time.Unix(int64(attempts), 0)
			must(t, os.Chtimes(path, stamp, stamp))
		}
		return n, err
	}
	result := s.scan([]string{root}, nil)
	checkPaths(t, result, root, path, kept)
	if attempts != maxHashAttempts || !result.Incomplete || len(result.Errors) != 1 ||
		result.Errors[0].Path != path || !errors.Is(result.Errors[0], errUnstable) ||
		result.Entries[1].SHA256 != "" || result.Entries[2].SHA256 != emptySHA256 {
		t.Fatalf("résultat après %d tentatives %+v", attempts, result)
	}
}

func TestScanDisappearedDuringRead(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "fichier")
	must(t, os.WriteFile(path, []byte("texte"), 0600))
	var s scanner
	s.readAt = func(fd int, buf []byte, offset int64) (int, error) {
		must(t, os.Remove(path))
		return unix.Pread(fd, buf, offset)
	}
	result := s.scan([]string{root}, nil)
	checkPaths(t, result, root)
	if result.Incomplete || len(result.Errors) != 0 {
		t.Fatalf("erreur après disparition de l’entrée %+v", result)
	}
}
