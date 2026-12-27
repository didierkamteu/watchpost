package baseline

import (
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"
)

func openDirectory(path string) (int, error) {
	fd, err := unix.Openat2(unix.AT_FDCWD, path, &unix.OpenHow{
		Flags:   unix.O_RDONLY | unix.O_DIRECTORY | unix.O_CLOEXEC,
		Resolve: unix.RESOLVE_NO_SYMLINKS,
	})
	if err != nil {
		return -1, fmt.Errorf("ouverture du répertoire %q (%w)", path, err)
	}
	return fd, nil
}

func publish(path string, ref Baseline) error {
	return publishWithDirSync(path, ref, unix.Fsync)
}

func publishWithDirSync(path string, ref Baseline, syncDir func(int) error) error {
	parent, err := openDirectory(filepath.Dir(path))
	if err != nil {
		return err
	}
	defer unix.Close(parent)
	return publishAt(parent, path, 0600, func(w io.Writer) error {
		return json.MarshalWrite(w, ref, json.Deterministic(true), jsontext.WithIndent("  "))
	}, syncDir)
}

func publishBytesAt(parent int, path string, mode os.FileMode, data []byte) error {
	return publishAt(parent, path, mode, func(w io.Writer) error {
		_, err := w.Write(data)
		return err
	}, unix.Fsync)
}

// Le fichier reste anonyme jusqu’à la publication. Sa fermeture suffit
// à le supprimer si l’écriture ou la création du lien échoue.
func publishAt(parent int, path string, mode os.FileMode, write func(io.Writer) error, syncDir func(int) error) error {
	fd, err := unix.Openat(parent, ".", unix.O_TMPFILE|unix.O_WRONLY|unix.O_CLOEXEC, 0600)
	if err != nil {
		return fmt.Errorf("création du fichier anonyme pour %q (%w)", path, err)
	}
	file := os.NewFile(uintptr(fd), path)
	defer file.Close()
	if err := write(file); err != nil {
		return fmt.Errorf("écriture de %q (%w)", path, err)
	}
	if err := file.Chmod(mode); err != nil {
		return fmt.Errorf("réglage des permissions de %q (%w)", path, err)
	}
	if err := file.Sync(); err != nil {
		return fmt.Errorf("synchronisation de %q (%w)", path, err)
	}
	// linkat refuse atomiquement un nom existant, y compris un lien cassé.
	source := fmt.Sprintf("/proc/self/fd/%d", fd)
	err = unix.Linkat(unix.AT_FDCWD, source, parent, filepath.Base(path), unix.AT_SYMLINK_FOLLOW)
	if errors.Is(err, unix.EEXIST) {
		return fmt.Errorf("la destination %q existe déjà (%w)", path, err)
	}
	if err != nil {
		return fmt.Errorf("publication de %q (%w)", path, err)
	}
	if err := syncDir(parent); err != nil {
		return fmt.Errorf("destination %q publiée, mais sa durabilité n’est pas garantie après l’échec de la synchronisation du répertoire parent (%w)", path, err)
	}
	return nil
}
