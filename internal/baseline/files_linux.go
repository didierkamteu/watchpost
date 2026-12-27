package baseline

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"unicode/utf8"

	"golang.org/x/sys/unix"
)

// Si le répertoire manque, créer uniquement le dernier composant et
// synchroniser son nom avant d’y publier les clés.
func openKeyDirectory(dir string) (int, error) {
	fd, err := openDirectory(dir)
	if !errors.Is(err, unix.ENOENT) {
		return fd, err
	}
	parent, err := openDirectory(filepath.Dir(dir))
	if err != nil {
		return -1, err
	}
	defer unix.Close(parent)
	if err := unix.Mkdirat(parent, filepath.Base(dir), 0700); err != nil {
		return -1, fmt.Errorf("création du répertoire de clés %q (%w)", dir, err)
	}
	if err := unix.Fsync(parent); err != nil {
		return -1, fmt.Errorf("répertoire %q créé, mais sa durabilité n’est pas garantie (%w)", dir, err)
	}
	return openDirectory(dir)
}

// Comme pour le scanner, identifier le fichier avant de l’ouvrir en lecture.
// Les permissions sont contrôlées sur le descripteur utilisé pour lire les octets.
func readRegular(path string, forbidden uint32, limit int64) ([]byte, error) {
	if !utf8.ValidString(path) {
		return nil, fmt.Errorf("chemin non UTF-8 %q", path)
	}
	fd, err := unix.Openat2(unix.AT_FDCWD, path, &unix.OpenHow{
		Flags:   unix.O_PATH | unix.O_CLOEXEC,
		Resolve: unix.RESOLVE_NO_SYMLINKS,
	})
	if err != nil {
		return nil, fmt.Errorf("ouverture de %q (%w)", path, err)
	}
	defer unix.Close(fd)
	var stat unix.Stat_t
	if err := unix.Fstat(fd, &stat); err != nil {
		return nil, fmt.Errorf("lecture des métadonnées de %q (%w)", path, err)
	}
	if stat.Mode&unix.S_IFMT != unix.S_IFREG {
		return nil, fmt.Errorf("fichier régulier attendu pour %q", path)
	}

	file, err := os.Open(fmt.Sprintf("/proc/self/fd/%d", fd))
	if err != nil {
		return nil, fmt.Errorf("ouverture en lecture de %q (%w)", path, err)
	}
	defer file.Close()
	var current unix.Stat_t
	if err := unix.Fstat(int(file.Fd()), &current); err != nil {
		return nil, fmt.Errorf("contrôle de %q (%w)", path, err)
	}
	if current.Dev != stat.Dev || current.Ino != stat.Ino || current.Mode&unix.S_IFMT != unix.S_IFREG {
		return nil, fmt.Errorf("fichier remplacé pendant l’ouverture de %q", path)
	}
	if current.Mode&forbidden != 0 {
		return nil, fmt.Errorf("permissions trop larges pour %q (%04o)", path, current.Mode&0777)
	}
	if limit == 0 {
		return io.ReadAll(file)
	}
	data, err := io.ReadAll(io.LimitReader(file, limit+1))
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("taille de %q supérieure à %d octets", path, limit)
	}
	return data, err
}
