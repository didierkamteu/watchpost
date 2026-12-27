// Package baseline construit et charge les références JSON de Watchpost.
package baseline

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/didierkamteu/watchpost/internal/config"
	"github.com/didierkamteu/watchpost/internal/scanner"
)

const (
	version   = 1
	algorithm = "sha256"
)

type Baseline struct {
	Version   int              `json:"version"`
	CreatedAt time.Time        `json:"created_at"`
	Algorithm string           `json:"algorithm"`
	ScopeHash string           `json:"scope_hash"`
	Entries   map[string]Entry `json:"entries"`
}

// Les pointeurs distinguent une valeur numérique de zéro d’un champ absent.
type Entry struct {
	Type   string  `json:"type"`
	Mode   *uint32 `json:"mode"`
	UID    *uint32 `json:"uid"`
	GID    *uint32 `json:"gid"`
	Size   *int64  `json:"size,omitzero"`
	SHA256 string  `json:"sha256,omitzero"`
	Target string  `json:"target,omitzero"`
}

// Create utilise les chemins normalisés par config.Load.
func Create(cfg config.Config, out string) error {
	if !utf8.ValidString(out) {
		return fmt.Errorf("chemin de sortie non UTF-8 %q", out)
	}
	if _, name := filepath.Split(out); name == "" || name == "." || name == ".." {
		return fmt.Errorf("nom de fichier de sortie attendu pour %q", out)
	}
	path, err := filepath.Abs(out)
	if err != nil {
		return fmt.Errorf("résolution du chemin de sortie (%w)", err)
	}
	if err := cfg.ValidateBaselinePath(path); err != nil {
		return err
	}
	result := scanner.Scan(cfg.Directories, cfg.Exclude)
	ref, err := build(cfg, result)
	if err != nil {
		return err
	}
	return publish(path, ref)
}

func build(cfg config.Config, result scanner.Result) (Baseline, error) {
	if result.Incomplete || len(result.Errors) != 0 {
		problems := []error{errors.New("parcours incomplet, référence refusée")}
		for _, issue := range result.Errors {
			problems = append(problems, fmt.Errorf("%s %q (%w)", issue.Op, issue.Path, issue.Err))
		}
		return Baseline{}, errors.Join(problems...)
	}
	scope, err := ScopeHash(cfg.Directories, cfg.Exclude)
	if err != nil {
		return Baseline{}, err
	}
	ref := Baseline{
		Version: version, CreatedAt: time.Now().UTC(), Algorithm: algorithm,
		ScopeHash: scope, Entries: make(map[string]Entry, len(result.Entries)),
	}
	for i := range result.Entries {
		item := &result.Entries[i]
		if _, exists := ref.Entries[item.Path]; exists {
			return Baseline{}, fmt.Errorf("chemin en double %q", item.Path)
		}
		entry := Entry{Type: item.Type, Mode: &item.Mode, UID: &item.UID, GID: &item.GID}
		switch item.Type {
		case "file":
			entry.Size, entry.SHA256 = &item.Size, item.SHA256
		case "symlink":
			entry.Target = item.Target
		}
		ref.Entries[item.Path] = entry
	}
	if err := ref.validate(); err != nil {
		return Baseline{}, err
	}
	return ref, nil
}

// ScopeHash sépare les deux listes pour préserver le rôle de chaque chemin.
func ScopeHash(directories, exclude []string) (string, error) {
	scope := struct {
		Directories []string `json:"directories"`
		Exclude     []string `json:"exclude"`
	}{slices.Clone(directories), slices.Clone(exclude)}
	slices.Sort(scope.Directories)
	slices.Sort(scope.Exclude)
	scope.Exclude = slices.Compact(scope.Exclude)
	data, err := json.Marshal(scope)
	if err != nil {
		return "", errors.New("chemin du périmètre non UTF-8")
	}
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:]), nil
}

func Load(path string) (Baseline, error) {
	if !utf8.ValidString(path) {
		return Baseline{}, fmt.Errorf("chemin de référence non UTF-8 %q", path)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return Baseline{}, fmt.Errorf("lecture de la référence (%w)", err)
	}
	if !utf8.Valid(data) {
		return Baseline{}, errors.New("référence non UTF-8")
	}
	var ref Baseline
	if err := json.Unmarshal(data, &ref, json.RejectUnknownMembers(true)); err != nil {
		var syntax *jsontext.SyntacticError
		var value *json.SemanticError
		switch {
		case errors.As(err, &syntax) && errors.Is(err, jsontext.ErrDuplicateName):
			return Baseline{}, fmt.Errorf("champ ou chemin en double %q", syntax.JSONPointer.LastToken())
		case errors.As(err, &value) && errors.Is(err, json.ErrUnknownName):
			return Baseline{}, fmt.Errorf("champ inconnu %q", value.JSONPointer.LastToken())
		default:
			return Baseline{}, errors.New("format JSON de la référence invalide")
		}
	}
	if err := ref.validate(); err != nil {
		return Baseline{}, err
	}
	return ref, nil
}

func (ref Baseline) validate() error {
	if ref.Version != version {
		return fmt.Errorf("version de référence non prise en charge (%d)", ref.Version)
	}
	if ref.CreatedAt.IsZero() {
		return errors.New("date de création absente ou invalide")
	}
	if ref.Algorithm != algorithm {
		return fmt.Errorf("algorithme non pris en charge %q", ref.Algorithm)
	}
	if !validHash(ref.ScopeHash) {
		return errors.New("empreinte du périmètre invalide")
	}
	if len(ref.Entries) == 0 {
		return errors.New("la référence ne contient aucune entrée")
	}
	for path, entry := range ref.Entries {
		if !utf8.ValidString(path) {
			return fmt.Errorf("chemin non UTF-8 %q", path)
		}
		if !utf8.ValidString(entry.Target) {
			return fmt.Errorf("cible non UTF-8 pour le lien %q", path)
		}
		if !filepath.IsAbs(path) || filepath.Clean(path) != path || strings.ContainsRune(path, 0) {
			return fmt.Errorf("chemin invalide %q", path)
		}
		if entry.Mode == nil || *entry.Mode > 07777 || entry.UID == nil || entry.GID == nil {
			return fmt.Errorf("métadonnées manquantes ou invalides pour %q", path)
		}
		if entry.Type == "file" {
			if entry.Size == nil || *entry.Size < 0 || !validHash(entry.SHA256) || entry.Target != "" {
				return fmt.Errorf("entrée de fichier invalide pour %q", path)
			}
			continue
		}
		if entry.Size != nil || entry.SHA256 != "" {
			return fmt.Errorf("taille ou empreinte interdite pour %q", path)
		}
		switch entry.Type {
		case "symlink":
			if entry.Target == "" || strings.ContainsRune(entry.Target, 0) {
				return fmt.Errorf("cible invalide pour %q", path)
			}
		case "directory", "fifo", "socket", "char_device", "block_device":
			if entry.Target != "" {
				return fmt.Errorf("cible interdite pour %q", path)
			}
		default:
			return fmt.Errorf("type inconnu pour %q", path)
		}
	}
	return nil
}

func validHash(value string) bool {
	if len(value) != sha256.Size*2 {
		return false
	}
	_, err := hex.DecodeString(value)
	return err == nil && value == strings.ToLower(value)
}
