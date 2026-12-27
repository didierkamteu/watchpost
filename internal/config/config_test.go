package config

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

const validJSON = `{
	"directories": ["/srv/data"],
	"exclude": ["/srv/data/cache"],
	"baseline": "/var/lib/watchpost/baseline.json",
	"public_key": "/etc/watchpost/public.key"
}`

func loadJSON(t *testing.T, data string) (Config, error) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(path, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	return Load(path)
}

func TestLoadDefaults(t *testing.T) {
	cfg, err := loadJSON(t, validJSON+" \n\t")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.RescanInterval != 15*time.Minute || cfg.Debounce != 200*time.Millisecond {
		t.Fatalf("durées par défaut incorrectes dans %+v", cfg)
	}
}

func TestLoadReadError(t *testing.T) {
	_, err := Load(t.TempDir())
	if !errors.Is(err, syscall.EISDIR) {
		t.Fatalf("cause EISDIR attendue, reçu %v", err)
	}
}

func TestLoadInvalidUTF8(t *testing.T) {
	if _, err := Load("/config\xff"); err == nil || !strings.Contains(err.Error(), "UTF-8") {
		t.Fatalf("chemin de configuration non UTF-8 accepté (%v)", err)
	}
	if _, err := loadJSON(t, strings.Replace(validJSON, "/srv/data", "/srv/\xff", 1)); err == nil || !strings.Contains(err.Error(), "UTF-8") {
		t.Fatalf("chemin non UTF-8 dans le JSON accepté (%v)", err)
	}
}

func TestLoadAllowedBoundaries(t *testing.T) {
	_, err := loadJSON(t, `{
		"directories": ["/proc-old", "/system", "/development"],
		"exclude": ["/proc", "/sys", "/dev"],
		"baseline": "/var/lib/watchpost/baseline.json",
		"public_key": "/etc/watchpost/public.key",
		"rescan_interval": "1s"
	}`)
	if err != nil {
		t.Fatal(err)
	}
}

func TestLoadNormalizedPaths(t *testing.T) {
	cfg, err := loadJSON(t, `{
		"directories": ["/srv//data/", "/srv/data-old"],
		"exclude": ["/srv/data/./cache/"],
		"baseline": "/srv/data/tmp/../cache/baseline.json",
		"public_key": "/keys//public.key",
		"rescan_interval": "1h30m",
		"debounce": "0s"
	}`)
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.Directories) != 2 || cfg.Directories[0] != "/srv/data" || cfg.Directories[1] != "/srv/data-old" ||
		len(cfg.Exclude) != 1 || cfg.Exclude[0] != "/srv/data/cache" ||
		cfg.Baseline != "/srv/data/cache/baseline.json" || cfg.PublicKey != "/keys/public.key" ||
		cfg.RescanInterval != 90*time.Minute || cfg.Debounce != 0 {
		t.Fatalf("configuration inattendue %+v", cfg)
	}
}

func TestLoadBaseline(t *testing.T) {
	for _, data := range []string{
		`{"directories":["/srv"], "exclude":["/srv/ref.json","/srv/ref.json.sig"], "baseline":"/srv/ref.json", "public_key":"/key"}`,
		`{"directories":["/srv"], "baseline":"/srv-old/ref.json", "public_key":"/key"}`,
	} {
		if _, err := loadJSON(t, data); err != nil {
			t.Errorf("configuration refusée %s (%v)", data, err)
		}
	}
}

func TestLoadRequiresSignatureExclusion(t *testing.T) {
	_, err := loadJSON(t, `{"directories":["/srv"], "exclude":["/srv/ref.json"], "baseline":"/srv/ref.json", "public_key":"/key"}`)
	if err == nil || !strings.Contains(err.Error(), "/srv/ref.json.sig") {
		t.Fatalf("exclusion manquante de la signature non signalée (%v)", err)
	}
}

func TestLoadExcludedBaselineStillValidates(t *testing.T) {
	data := `{
		"directories": ["/srv/data", "/opt/app"],
		"exclude": ["/srv/data/ref.json", "/srv/data/ref.json.sig"],
		"baseline": "/srv/data/ref.json",
		"public_key": "/key"
	}`
	t.Run("autre racine exclue", func(t *testing.T) {
		_, err := loadJSON(t, strings.Replace(data, `"/srv/data/ref.json.sig"`, `"/srv/data/ref.json.sig", "/opt"`, 1))
		if err == nil || !strings.Contains(err.Error(), "/opt/app") {
			t.Fatalf("rejet attendu pour /opt/app, reçu %v", err)
		}
	})
	t.Run("clé relative", func(t *testing.T) {
		_, err := loadJSON(t, strings.Replace(data, "/key", "key", 1))
		if err == nil || !strings.Contains(err.Error(), "public_key") {
			t.Fatalf("rejet attendu pour public_key, reçu %v", err)
		}
	})
}

func TestLoadInvalidJSON(t *testing.T) {
	tests := []struct{ name, data, want string }{
		{"vide", "", "JSON"},
		{"inachevé", `{"directories":`, "JSON"},
		{"tableau", `[]`, "objet JSON"},
		{"second objet", validJSON + `{}`, "JSON invalide"},
		{"texte après l’objet", validJSON + " suite", "JSON invalide"},
		{"option inconnue", `{"unknown":true}`, `option inconnue "unknown"`},
		{"casse incorrecte", `{"Directories":[]}`, `option inconnue "Directories"`},
		{"option en double", `{"baseline":"/a","baseline":"/b"}`, `option en double "baseline"`},
		{"type incorrect", `{"directories":"/srv"}`, "directories"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := loadJSON(t, tt.data)
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("erreur attendue contenant %q, reçu %v", tt.want, err)
			}
		})
	}
}

func TestLoadInvalidPaths(t *testing.T) {
	tests := []struct{ name, old, replacement, want string }{
		{"racine vide", `"/srv/data"`, `""`, "directories"},
		{"référence vide", "/var/lib/watchpost/baseline.json", "", "baseline"},
		{"clé vide", "/etc/watchpost/public.key", "", "public_key"},
		{"racines vides", `["/srv/data"]`, "[]", "directories"},
		{"racine relative", `"/srv/data"`, `"data"`, "directories"},
		{"exclusion relative", "/srv/data/cache", "../cache", "exclude"},
		{"référence relative", "/var/lib/watchpost/baseline.json", "ref.json", "baseline"},
		{"clé relative", "/etc/watchpost/public.key", "./public.key", "public_key"},
		{"octet nul", "/etc/watchpost/public.key", `/clé\u0000`, "public_key"},
		{"doublon", `"/srv/data"`, `"/srv/data", "/srv/./data/"`, "chevauchent"},
		{"racine enfant", `"/srv/data"`, `"/srv/data", "/srv/data/sub"`, "chevauchent"},
		{"racine parente", `"/srv/data"`, `"/srv/data", "/srv"`, "chevauchent"},
		{"racine système", `"/srv/data"`, `"/"`, "interdite"},
		{"proc", `"/srv/data"`, `"/proc"`, "interdite"},
		{"sous-dossier proc", `"/srv/data"`, `"/proc/self"`, "interdite"},
		{"sys", `"/srv/data"`, `"/sys"`, "interdite"},
		{"sous-dossier sys", `"/srv/data"`, `"/sys/kernel"`, "interdite"},
		{"dev", `"/srv/data"`, `"/dev"`, "interdite"},
		{"sous-dossier dev", `"/srv/data"`, `"/dev/shm"`, "interdite"},
		{"racine normalisée", `"/srv/data"`, `"/srv/../proc/self"`, "interdite"},
		{"exclusion égale", "/srv/data/cache", "/srv/data", "exclusion"},
		{"exclusion parente", "/srv/data/cache", "/srv", "exclusion"},
		{"exclusion globale", "/srv/data/cache", "/", "exclusion"},
		{"exclusion normalisée", "/srv/data/cache", "/srv/data/cache/..", "exclusion"},
		{"référence surveillée", "/var/lib/watchpost", "/srv/data", "sans exclusion"},
		{"exclusion partielle", "/var/lib/watchpost", "/srv/data/cache-old", "sans exclusion"},
		{"sortie de l’exclusion", "/var/lib/watchpost", "/srv/data/cache/..", "sans exclusion"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := loadJSON(t, strings.Replace(validJSON, tt.old, tt.replacement, 1))
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("erreur attendue contenant %q, reçu %v", tt.want, err)
			}
		})
	}
}

func TestLoadInvalidDurations(t *testing.T) {
	tests := []struct{ field, value string }{
		{"rescan_interval", `"15"`},
		{"rescan_interval", `"-1s"`},
		{"rescan_interval", `"0s"`},
		{"rescan_interval", `"999ms"`},
		{"debounce", `"invalide"`},
		{"debounce", `"-200ms"`},
		{"debounce", `200`},
		{"debounce", `null`},
	}
	for _, tt := range tests {
		t.Run(tt.field+"="+tt.value, func(t *testing.T) {
			data := strings.TrimSuffix(validJSON, "}") + `, "` + tt.field + `":` + tt.value + "}"
			_, err := loadJSON(t, data)
			if err == nil || !strings.Contains(err.Error(), tt.field) {
				t.Fatalf("erreur attendue pour %s, reçu %v", tt.field, err)
			}
		})
	}
}
