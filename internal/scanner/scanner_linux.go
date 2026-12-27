// Package scanner inventorie les entrées d’une arborescence Linux en lecture seule.
package scanner

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"golang.org/x/sys/unix"
)

// Entry décrit l’objet lui-même. Mode contient les permissions et les bits
// spéciaux Unix (07777). Target conserve le texte du lien, sans résolution.
type Entry struct {
	Path   string
	Type   string
	Mode   uint32
	UID    uint32
	GID    uint32
	Size   int64
	Target string
}

type Result struct {
	Entries    []Entry
	Errors     []*os.PathError
	Incomplete bool
}

// Scan attend les chemins absolus et normalisés de la configuration validée.
// Les racines font partie de l’inventaire. Les deux listes sont triées par chemin.
func Scan(directories, exclude []string) Result {
	var result Result
	excluded := make(map[string]bool, len(exclude))
	for _, path := range exclude {
		excluded[path] = true
	}
	for _, root := range directories {
		fd, err := unix.Openat2(unix.AT_FDCWD, root, &unix.OpenHow{
			Flags:   unix.O_PATH | unix.O_DIRECTORY | unix.O_CLOEXEC,
			Resolve: unix.RESOLVE_NO_SYMLINKS,
		})
		if err != nil {
			result.report(root, "ouverture de la racine", err)
			continue
		}
		result.walk(fd, root, ".", excluded)
		unix.Close(fd)
	}
	slices.SortFunc(result.Entries, func(a, b Entry) int {
		return strings.Compare(a.Path, b.Path)
	})
	slices.SortFunc(result.Errors, func(a, b *os.PathError) int {
		return strings.Compare(a.Path, b.Path)
	})
	return result
}

func (r *Result) report(path, op string, err error) {
	r.Incomplete = true
	r.Errors = append(r.Errors, &os.PathError{Op: op, Path: path, Err: err})
}

func (r *Result) walk(rootFD int, root, relative string, excluded map[string]bool) {
	path := filepath.Join(root, relative)
	// Écarter le répertoire avant de l’ouvrir écarte aussi tous ses descendants.
	if excluded[path] {
		return
	}
	fd := rootFD
	if relative != "." {
		// Repartir de la racine pour contrôler à nouveau tous les parents.
		var err error
		fd, err = unix.Openat2(rootFD, relative, &unix.OpenHow{
			Flags:   unix.O_PATH | unix.O_NOFOLLOW | unix.O_CLOEXEC,
			Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS,
		})
		if errors.Is(err, unix.ENOENT) {
			// L’entrée ou un de ses parents a disparu depuis l’énumération.
			return
		}
		if err != nil {
			r.report(path, "ouverture de l’entrée", err)
			return
		}
	}
	names := r.inspect(fd, path)
	if fd != rootFD {
		unix.Close(fd)
	}
	for _, name := range names {
		r.walk(rootFD, root, filepath.Join(relative, name), excluded)
	}
}

func (r *Result) inspect(fd int, path string) []string {
	var stat unix.Stat_t
	if err := unix.Fstat(fd, &stat); err != nil {
		r.report(path, "lecture des métadonnées", err)
		return nil
	}
	entry := Entry{
		Path: path, Type: entryType(stat.Mode), Mode: stat.Mode & 07777,
		UID: stat.Uid, GID: stat.Gid, Size: stat.Size,
	}
	var names []string
	switch entry.Type {
	case "directory":
		var err error
		names, err = readDirectory(fd, path)
		if err != nil {
			r.report(path, "lecture du répertoire", err)
		}
	case "symlink":
		target, err := readTarget(fd)
		if err != nil {
			r.report(path, "lecture du lien", err)
		}
		entry.Target = target
	}
	r.Entries = append(r.Entries, entry)
	return names
}

func readDirectory(fd int, path string) ([]string, error) {
	// Seul un répertoire peut être ouvert en lecture. Le point désigne
	// l’objet déjà identifié par fstat, même si son nom a été remplacé.
	dirFD, err := unix.Openat2(fd, ".", &unix.OpenHow{
		Flags:   unix.O_RDONLY | unix.O_DIRECTORY | unix.O_CLOEXEC,
		Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS,
	})
	if err != nil {
		return nil, err
	}
	dir := os.NewFile(uintptr(dirFD), path)
	defer dir.Close()
	return dir.Readdirnames(-1)
}

func readTarget(fd int) (string, error) {
	// Un tampon rempli exactement peut indiquer une cible tronquée.
	for size := 128; size <= unix.PathMax; size *= 2 {
		buf := make([]byte, size)
		n, err := unix.Readlinkat(fd, "", buf)
		if err != nil {
			return "", err
		}
		if n < len(buf) {
			return string(buf[:n]), nil
		}
	}
	return "", fmt.Errorf("cible trop longue (%w)", unix.ENAMETOOLONG)
}

func entryType(mode uint32) string {
	switch mode & unix.S_IFMT {
	case unix.S_IFREG:
		return "file"
	case unix.S_IFDIR:
		return "directory"
	case unix.S_IFLNK:
		return "symlink"
	case unix.S_IFIFO:
		return "fifo"
	case unix.S_IFSOCK:
		return "socket"
	case unix.S_IFCHR:
		return "char_device"
	case unix.S_IFBLK:
		return "block_device"
	default:
		return "unknown"
	}
}
