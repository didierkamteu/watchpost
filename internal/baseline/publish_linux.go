package baseline

import (
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"
)

func publish(path string, ref Baseline) error {
	return publishWithDirSync(path, ref, unix.Fsync)
}

// Le fichier reste anonyme jusqu’à la publication. Sa fermeture suffit
// à le supprimer si l’écriture ou la création du lien échoue.
func publishWithDirSync(path string, ref Baseline, syncDir func(int) error) error {
	parent, err := unix.Openat2(unix.AT_FDCWD, filepath.Dir(path), &unix.OpenHow{
		Flags:   unix.O_RDONLY | unix.O_DIRECTORY | unix.O_CLOEXEC,
		Resolve: unix.RESOLVE_NO_SYMLINKS,
	})
	if err != nil {
		return fmt.Errorf("ouverture du répertoire de sortie de %q (%w)", path, err)
	}
	defer unix.Close(parent)
	fd, err := unix.Openat(parent, ".", unix.O_TMPFILE|unix.O_WRONLY|unix.O_CLOEXEC, 0600)
	if err != nil {
		return fmt.Errorf("création du fichier anonyme pour %q (%w)", path, err)
	}
	file := os.NewFile(uintptr(fd), path)
	defer file.Close()
	if err := json.MarshalWrite(file, ref, json.Deterministic(true), jsontext.WithIndent("  ")); err != nil {
		return fmt.Errorf("écriture de la référence (%w)", err)
	}
	if err := file.Sync(); err != nil {
		return fmt.Errorf("synchronisation de la référence (%w)", err)
	}
	// linkat refuse atomiquement un nom existant, y compris un lien cassé.
	source := fmt.Sprintf("/proc/self/fd/%d", fd)
	err = unix.Linkat(unix.AT_FDCWD, source, parent, filepath.Base(path), unix.AT_SYMLINK_FOLLOW)
	if errors.Is(err, unix.EEXIST) {
		return fmt.Errorf("la destination %q existe déjà (%w)", path, err)
	}
	if err != nil {
		return fmt.Errorf("publication de la référence %q (%w)", path, err)
	}
	if err := syncDir(parent); err != nil {
		return fmt.Errorf("référence %q publiée, mais sa durabilité n’est pas garantie après l’échec de la synchronisation du répertoire parent (%w)", path, err)
	}
	return nil
}
