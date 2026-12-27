package scanner

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"

	"golang.org/x/sys/unix"
)

const maxHashAttempts = 3

var (
	errDisappeared = errors.New("entrée disparue pendant le calcul")
	errReplaced    = errors.New("fichier remplacé pendant le calcul")
	errUnstable    = errors.New("fichier modifié pendant le calcul")
)

// Conserver le répertoire des descripteurs pendant tout le parcours.
func openProcFD() (int, error) {
	fd, err := unix.Openat2(unix.AT_FDCWD, "/proc/self/fd", &unix.OpenHow{
		Flags:   unix.O_PATH | unix.O_DIRECTORY | unix.O_CLOEXEC,
		Resolve: unix.RESOLVE_NO_MAGICLINKS,
	})
	if err != nil {
		return -1, fmt.Errorf("ouverture de /proc/self/fd (%w)", err)
	}
	var fs unix.Statfs_t
	if err := unix.Fstatfs(fd, &fs); err != nil {
		unix.Close(fd)
		return -1, fmt.Errorf("identification de procfs (%w)", err)
	}
	if fs.Type != unix.PROC_SUPER_MAGIC {
		unix.Close(fd)
		return -1, errors.New("/proc/self/fd ne se trouve pas sur procfs")
	}
	return fd, nil
}

// pathFD reste ouvert depuis le fstat qui a identifié le fichier régulier.
// Seul le lien du noyau correspondant à ce descripteur est suivi. Rouvrir le
// nom surveillé en lecture pourrait activer un périphérique substitué.
func (s *scanner) hashFile(pathFD int, relative string, stat *unix.Stat_t) (string, error) {
	if s.procErr != nil {
		return "", s.procErr
	}
	fd, err := unix.Openat2(s.procFD, strconv.Itoa(pathFD), &unix.OpenHow{
		Flags: unix.O_RDONLY | unix.O_CLOEXEC | unix.O_NONBLOCK | unix.O_NOCTTY,
	})
	if err != nil {
		return "", fmt.Errorf("ouverture en lecture (%w)", err)
	}
	defer unix.Close(fd)

	for attempt := 0; attempt < maxHashAttempts; attempt++ {
		var before, after unix.Stat_t
		if err := unix.Fstat(fd, &before); err != nil {
			return "", err
		}
		if before.Mode&unix.S_IFMT != unix.S_IFREG || before.Dev != stat.Dev || before.Ino != stat.Ino {
			return "", errReplaced
		}
		*stat = before
		digest, readErr := s.digest(fd, before.Size)
		if readErr != nil && !errors.Is(readErr, errUnstable) {
			return "", readErr
		}
		if err := unix.Fstat(fd, &after); err != nil {
			return "", err
		}
		*stat = after
		if err := s.checkIdentity(relative, after); err != nil {
			return "", err
		}
		if readErr == nil && unchanged(before, after) {
			return digest, nil
		}
	}
	return "", fmt.Errorf("%w après %d tentatives", errUnstable, maxHashAttempts)
}

func unchanged(before, after unix.Stat_t) bool {
	return before.Size == after.Size && before.Mtim == after.Mtim && before.Ctim == after.Ctim
}

// Un descripteur reste valide après un renommage. Vérifier aussi le nom
// depuis la racine, sans jamais ouvrir son éventuel remplaçant en lecture.
func (s *scanner) checkIdentity(relative string, readStat unix.Stat_t) error {
	fd, err := s.openPath(relative)
	if errors.Is(err, unix.ENOENT) {
		return errDisappeared
	}
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	var current unix.Stat_t
	if err := unix.Fstat(fd, &current); err != nil {
		return err
	}
	if current.Dev != readStat.Dev || current.Ino != readStat.Ino || current.Mode&unix.S_IFMT != unix.S_IFREG {
		return errReplaced
	}
	return nil
}

// Limiter chaque tentative à la taille initiale, même en cas d’ajouts continus.
// Les lectures positionnelles reprennent à zéro à chaque tentative.
func (s *scanner) digest(fd int, size int64) (string, error) {
	h := sha256.New()
	for offset := int64(0); offset < size; {
		buf := s.buffer[:min(int64(len(s.buffer)), size-offset)]
		n, err := s.readAt(fd, buf, offset)
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil {
			return "", fmt.Errorf("lecture du fichier (%w)", err)
		}
		if n == 0 {
			return "", errUnstable
		}
		h.Write(buf[:n])
		offset += int64(n)
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}
