// Package config charge et valide la configuration de Watchpost.
package config

import (
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unicode/utf8"
)

type Config struct {
	Directories    []string
	Exclude        []string
	Baseline       string
	PublicKey      string
	RescanInterval time.Duration
	Debounce       time.Duration
}

// Load valide les chemins sans ouvrir les fichiers désignés par la configuration.
func Load(path string) (Config, error) {
	if !utf8.ValidString(path) {
		return Config{}, fmt.Errorf("chemin de configuration non UTF-8 %q", path)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		switch {
		case errors.Is(err, os.ErrNotExist):
			return Config{}, fmt.Errorf("fichier de configuration %q introuvable", path)
		case errors.Is(err, os.ErrPermission):
			return Config{}, fmt.Errorf("accès refusé au fichier de configuration %q", path)
		default:
			return Config{}, fmt.Errorf("lecture impossible du fichier de configuration (%w)", err)
		}
	}
	if !utf8.Valid(data) {
		return Config{}, errors.New("configuration non UTF-8")
	}

	var raw struct {
		Directories    []string `json:"directories"`
		Exclude        []string `json:"exclude"`
		Baseline       string   `json:"baseline"`
		PublicKey      string   `json:"public_key"`
		RescanInterval string   `json:"rescan_interval"`
		Debounce       string   `json:"debounce"`
	}
	raw.RescanInterval = "15m"
	raw.Debounce = "200ms"
	if err := json.Unmarshal(data, &raw, json.RejectUnknownMembers(true)); err != nil {
		return Config{}, jsonError(err)
	}

	cfg := Config{
		Directories: raw.Directories,
		Exclude:     raw.Exclude,
		Baseline:    raw.Baseline,
		PublicKey:   raw.PublicKey,
	}
	cfg.RescanInterval, err = time.ParseDuration(raw.RescanInterval)
	if err != nil || cfg.RescanInterval < time.Second {
		return Config{}, errors.New("rescan_interval doit être une durée d’au moins 1s")
	}
	cfg.Debounce, err = time.ParseDuration(raw.Debounce)
	if err != nil || cfg.Debounce < 0 {
		return Config{}, errors.New("debounce doit être une durée positive ou nulle")
	}
	if err := cfg.validatePaths(); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

func jsonError(err error) error {
	var syntax *jsontext.SyntacticError
	if errors.As(err, &syntax) {
		if errors.Is(err, jsontext.ErrDuplicateName) {
			return fmt.Errorf("option en double %q", syntax.JSONPointer.LastToken())
		}
		return fmt.Errorf("JSON invalide à l’octet %d", syntax.ByteOffset+1)
	}
	var value *json.SemanticError
	if errors.As(err, &value) && value.JSONPointer != "" {
		if errors.Is(err, json.ErrUnknownName) {
			return fmt.Errorf("option inconnue %q", value.JSONPointer.LastToken())
		}
		return fmt.Errorf("valeur JSON invalide pour %q", value.JSONPointer)
	}
	return errors.New("la configuration doit être un objet JSON")
}

func (c *Config) validatePaths() error {
	if len(c.Directories) == 0 {
		return errors.New("directories doit contenir au moins un répertoire")
	}
	for i := range c.Directories {
		if err := cleanPath("directories", &c.Directories[i]); err != nil {
			return err
		}
		root := c.Directories[i]
		if root == "/" || contains("/proc", root) || contains("/sys", root) || contains("/dev", root) {
			return fmt.Errorf("racine de surveillance interdite %q", root)
		}
		for _, other := range c.Directories[:i] {
			if contains(root, other) || contains(other, root) {
				return fmt.Errorf("les racines %q et %q se chevauchent", root, other)
			}
		}
	}
	for i := range c.Exclude {
		if err := cleanPath("exclude", &c.Exclude[i]); err != nil {
			return err
		}
		for _, root := range c.Directories {
			if contains(c.Exclude[i], root) {
				return fmt.Errorf("l’exclusion %q couvre la racine surveillée %q", c.Exclude[i], root)
			}
		}
	}
	if err := cleanPath("baseline", &c.Baseline); err != nil {
		return err
	}
	if err := c.ValidateBaselinePath(c.Baseline); err != nil {
		return err
	}
	return cleanPath("public_key", &c.PublicKey)
}

// ValidateBaselinePath vérifie la référence et sa signature séparée.
// La même règle s’applique à la référence configurée et à la sortie de la CLI.
func (c Config) ValidateBaselinePath(path string) error {
	if c.monitors(path) {
		return fmt.Errorf("la référence %q se trouve dans le périmètre surveillé sans exclusion", path)
	}
	if c.monitors(path + ".sig") {
		return fmt.Errorf("la signature %q se trouve dans le périmètre surveillé sans exclusion", path+".sig")
	}
	return nil
}

func (c Config) monitors(path string) bool {
	for _, excluded := range c.Exclude {
		if contains(excluded, path) {
			return false
		}
	}
	for _, root := range c.Directories {
		if contains(root, path) {
			return true
		}
	}
	return false
}

func cleanPath(field string, path *string) error {
	if !filepath.IsAbs(*path) || strings.ContainsRune(*path, 0) {
		return fmt.Errorf("%s exige un chemin absolu valide, reçu %q", field, *path)
	}
	*path = filepath.Clean(*path)
	return nil
}

// Les deux chemins sont absolus et déjà normalisés.
func contains(root, path string) bool {
	return root == "/" || path == root || strings.HasPrefix(path, root+"/")
}
