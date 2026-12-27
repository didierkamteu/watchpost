package baseline

import (
	"bytes"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"path/filepath"
	"unicode/utf8"

	"golang.org/x/sys/unix"
)

// GenerateKeys publie chaque clé sans remplacer de fichier existant.
func GenerateKeys(dir string) error {
	if dir == "" || !utf8.ValidString(dir) {
		return fmt.Errorf("répertoire de clés vide ou non UTF-8 %q", dir)
	}
	dir = filepath.Clean(dir)
	parent, err := openKeyDirectory(dir)
	if err != nil {
		return err
	}
	defer unix.Close(parent)

	// Refuser une paire partielle préexistante avant de publier la première clé.
	for _, name := range []string{"private.key", "public.key"} {
		var stat unix.Stat_t
		err := unix.Fstatat(parent, name, &stat, unix.AT_SYMLINK_NOFOLLOW)
		if err == nil {
			return fmt.Errorf("la destination %q existe déjà (%w)", filepath.Join(dir, name), unix.EEXIST)
		}
		if !errors.Is(err, unix.ENOENT) {
			return fmt.Errorf("contrôle de la destination %q (%w)", name, err)
		}
	}
	public, private, err := ed25519.GenerateKey(nil)
	if err != nil {
		return fmt.Errorf("génération des clés Ed25519 (%w)", err)
	}
	privateDER, err := x509.MarshalPKCS8PrivateKey(private)
	if err != nil {
		return fmt.Errorf("encodage PKCS#8 (%w)", err)
	}
	publicDER, err := x509.MarshalPKIXPublicKey(public)
	if err != nil {
		return fmt.Errorf("encodage PKIX (%w)", err)
	}
	privatePEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: privateDER})
	publicPEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: publicDER})
	if err := publishBytesAt(parent, filepath.Join(dir, "private.key"), 0600, privatePEM); err != nil {
		return err
	}
	if err := publishBytesAt(parent, filepath.Join(dir, "public.key"), 0644, publicPEM); err != nil {
		return fmt.Errorf("clé privée déjà publiée, erreur sur la clé publique (%w)", err)
	}
	return nil
}

func readPEM(path, kind string, forbidden uint32) ([]byte, error) {
	data, err := readRegular(path, forbidden, 16*1024)
	if err != nil {
		return nil, err
	}
	data = bytes.TrimSpace(data)
	block, rest := pem.Decode(data)
	if block == nil || block.Type != kind || len(block.Headers) != 0 || len(rest) != 0 ||
		!bytes.HasPrefix(data, []byte("-----BEGIN "+kind+"-----")) || bytes.Count(data, []byte("-----BEGIN ")) != 1 {
		return nil, fmt.Errorf("bloc PEM %q unique attendu dans %q", kind, path)
	}
	return block.Bytes, nil
}

func readPrivateKey(path string) (ed25519.PrivateKey, error) {
	der, err := readPEM(path, "PRIVATE KEY", 0077)
	if err != nil {
		return nil, fmt.Errorf("clé privée (%w)", err)
	}
	key, err := x509.ParsePKCS8PrivateKey(der)
	private, ok := key.(ed25519.PrivateKey)
	if err != nil || !ok || len(private) != ed25519.PrivateKeySize {
		return nil, errors.New("clé privée Ed25519 au format PKCS#8 attendue")
	}
	return private, nil
}

func readPublicKey(path string) (ed25519.PublicKey, error) {
	der, err := readPEM(path, "PUBLIC KEY", 0022)
	if err != nil {
		return nil, fmt.Errorf("clé publique (%w)", err)
	}
	key, err := x509.ParsePKIXPublicKey(der)
	public, ok := key.(ed25519.PublicKey)
	if err != nil || !ok || len(public) != ed25519.PublicKeySize {
		return nil, errors.New("clé publique Ed25519 au format PKIX attendue")
	}
	return public, nil
}

// Sign valide le document avant de signer ses octets sans réencodage.
func Sign(keyPath, path string) error {
	data, err := readRegular(path, 0, 0)
	if err != nil {
		return fmt.Errorf("lecture de la référence (%w)", err)
	}
	if _, err := parse(data); err != nil {
		return err
	}
	key, err := readPrivateKey(keyPath)
	if err != nil {
		return err
	}
	parent, err := openDirectory(filepath.Dir(path))
	if err != nil {
		return err
	}
	defer unix.Close(parent)
	return publishBytesAt(parent, path+".sig", 0644, ed25519.Sign(key, data))
}

// Load authentifie la référence avant toute analyse de son contenu.
func Load(path, publicKeyPath string) (Baseline, error) {
	key, err := readPublicKey(publicKeyPath)
	if err != nil {
		return Baseline{}, err
	}
	sig, err := readRegular(path+".sig", 0, ed25519.SignatureSize)
	if err != nil {
		return Baseline{}, fmt.Errorf("lecture de la signature (%w)", err)
	}
	if len(sig) != ed25519.SignatureSize {
		return Baseline{}, errors.New("taille de signature Ed25519 invalide")
	}
	data, err := readRegular(path, 0, 0)
	if err != nil {
		return Baseline{}, fmt.Errorf("lecture de la référence (%w)", err)
	}
	if !ed25519.Verify(key, data, sig) {
		return Baseline{}, errors.New("signature Ed25519 invalide")
	}
	return parse(data)
}
