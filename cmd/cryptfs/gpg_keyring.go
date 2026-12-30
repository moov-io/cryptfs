// Licensed to The Moov Authors under one or more contributor
// license agreements. See the NOTICE file distributed with
// this work for additional information regarding copyright
// ownership. The Moov Authors licenses this file to you under
// the Apache License, Version 2.0 (the "License"); you may
// not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing,
// software distributed under the License is distributed on an
// "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY
// KIND, either express or implied.  See the License for the
// specific language governing permissions and limitations
// under the License.

package main

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/armor"

	"github.com/moov-io/cryptfs"
)

func openGPGKeyringCryptor(keyringPath, keyQuery, passwordFile string, forEncrypt bool) (cryptfs.Cryptor, error) {
	var password []byte
	if !forEncrypt && passwordFile != "" {
		var err error
		password, err = readPassword(passwordFile)
		if err != nil {
			return nil, fmt.Errorf("GPG password: %w", err)
		}
		defer cryptfs.Clear(password)
	}

	resolved, err := resolveGPGKeyringPath(keyringPath)
	if err != nil {
		return nil, err
	}

	info, err := os.Stat(resolved)
	if err != nil {
		return nil, fmt.Errorf("gpg keyring: %w", err)
	}

	var entities openpgp.EntityList
	if info.IsDir() {
		entities, err = loadKeyringFromDir(resolved, keyQuery, password, forEncrypt)
	} else {
		entities, err = readKeyringFile(resolved)
	}
	if err != nil {
		return nil, err
	}

	entity, err := selectKeyringEntity(entities, keyQuery)
	if err != nil {
		return nil, err
	}

	if forEncrypt {
		armored, err := armorEntityPublicKey(entity)
		if err != nil {
			return nil, fmt.Errorf("gpg keyring: serialize public key: %w", err)
		}
		return cryptfs.NewGPGEncryptor(bytes.NewReader(armored))
	}

	if entity.PrivateKey == nil {
		return nil, errors.New("gpg keyring: selected key does not contain a private key")
	}
	armored, err := armorEntityPrivateKey(entity)
	if err != nil {
		return nil, fmt.Errorf("gpg keyring: serialize private key: %w", err)
	}
	defer cryptfs.Clear(armored)
	return cryptfs.NewGPGDecryptor(bytes.NewReader(armored), password)
}

func resolveGPGKeyringPath(keyringPath string) (string, error) {
	if keyringPath != "" {
		return keyringPath, nil
	}
	if gnupgHome := os.Getenv("GNUPGHOME"); gnupgHome != "" {
		return gnupgHome, nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("gpg keyring: determine home directory: %w", err)
	}
	return filepath.Join(home, ".gnupg"), nil
}

var errNoArmor = errors.New("no ASCII-armored blocks found")

func readKeyringFile(path string) (openpgp.EntityList, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("gpg keyring: %w", err)
	}
	defer cryptfs.Clear(data)

	entities, armorErr := readArmoredKeyRingAll(data)
	if armorErr == nil {
		return entities, nil
	}
	// A binary keyring can contain a delimiter line in a user ID.
	entities, err = openpgp.ReadKeyRing(bytes.NewReader(data))
	if err != nil {
		if !errors.Is(armorErr, errNoArmor) {
			err = armorErr
		}
		return nil, fmt.Errorf("gpg keyring: read %s: %w", path, err)
	}
	return entities, nil
}

// readArmoredKeyRingAll parses every concatenated ASCII-armored block in data.
// openpgp.ReadArmoredKeyRing stops after the first armor block.
func readArmoredKeyRingAll(data []byte) (openpgp.EntityList, error) {
	blocks, err := splitArmoredBlocks(data)
	if err != nil {
		return nil, err
	}
	if len(blocks) == 0 {
		return nil, errNoArmor
	}
	var all openpgp.EntityList
	for _, block := range blocks {
		entities, err := openpgp.ReadArmoredKeyRing(bytes.NewReader(block))
		if err != nil {
			return nil, err
		}
		all = append(all, entities...)
	}
	return all, nil
}

func isArmorDelimiter(trimmed, prefix, suffix []byte) bool {
	return len(trimmed) > len(prefix)+len(suffix) &&
		bytes.HasPrefix(trimmed, prefix) &&
		bytes.HasSuffix(trimmed, suffix)
}

// splitArmoredBlocks returns sub-slices of data covering each ASCII-armored
// block from its "-----BEGIN ...-----" delimiter line through its matching
// "-----END ...-----" delimiter line outside the header section.
func splitArmoredBlocks(data []byte) ([][]byte, error) {
	var blocks [][]byte
	beginPrefix := []byte("-----BEGIN ")
	endPrefix := []byte("-----END ")
	delimSuffix := []byte("-----")

	offset := 0
	blockStart := -1
	var endMarker []byte
	inHeaders := false

	for offset < len(data) {
		nl := bytes.IndexByte(data[offset:], '\n')
		nextOffset := len(data)
		if nl >= 0 {
			nextOffset = offset + nl + 1
		}
		trimmed := bytes.TrimSpace(data[offset:nextOffset])

		if blockStart < 0 {
			if isArmorDelimiter(trimmed, beginPrefix, delimSuffix) {
				blockType := trimmed[len(beginPrefix) : len(trimmed)-len(delimSuffix)]
				endMarker = make([]byte, 0, len(endPrefix)+len(blockType)+len(delimSuffix))
				endMarker = append(endMarker, endPrefix...)
				endMarker = append(endMarker, blockType...)
				endMarker = append(endMarker, delimSuffix...)
				blockStart = offset
				inHeaders = true
			}
		} else if inHeaders {
			// Never let a later block supply the missing header separator.
			if isArmorDelimiter(trimmed, beginPrefix, delimSuffix) || isArmorDelimiter(trimmed, endPrefix, delimSuffix) {
				return nil, errors.New("missing blank line after armor headers")
			}
			if len(trimmed) == 0 {
				inHeaders = false
			}
		} else if bytes.Equal(trimmed, endMarker) {
			blocks = append(blocks, data[blockStart:nextOffset])
			blockStart = -1
			endMarker = nil
		} else if isArmorDelimiter(trimmed, endPrefix, delimSuffix) {
			return nil, fmt.Errorf("mismatched armor end delimiter %q, expected %q", string(trimmed), string(endMarker))
		} else if isArmorDelimiter(trimmed, beginPrefix, delimSuffix) {
			return nil, fmt.Errorf("unexpected nested armor begin delimiter %q before %q", string(trimmed), string(endMarker))
		}

		offset = nextOffset
	}
	if blockStart >= 0 {
		return nil, fmt.Errorf("unterminated armor block: missing %q", string(endMarker))
	}
	return blocks, nil
}

func loadKeyringFromDir(dir, keyQuery string, password []byte, forEncrypt bool) (openpgp.EntityList, error) {
	ringName := "secring.gpg"
	exportFlag := "--export-secret-keys"
	if forEncrypt {
		ringName = "pubring.gpg"
		exportFlag = "--export"
	}

	// GnuPG 2.1+ imports secring.gpg into gpg-agent once, creates
	// .gpg-v21-migrated, and leaves the old secring.gpg behind. Newer keys are
	// not written to secring.gpg, so export from gpg instead.
	stale := false
	if !forEncrypt {
		if _, err := os.Stat(filepath.Join(dir, ".gpg-v21-migrated")); err == nil {
			stale = true
		}
	}

	ringPath := filepath.Join(dir, ringName)
	if _, err := os.Stat(ringPath); err == nil && !stale {
		return readKeyringFile(ringPath)
	} else if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("gpg keyring: %w", err)
	}

	gpgBin, err := exec.LookPath("gpg")
	if err != nil {
		return nil, fmt.Errorf("gpg keyring: no usable %s and gpg binary is unavailable: %w", ringPath, err)
	}

	args := []string{"--homedir", gpgPathArg(gpgBin, dir), "--batch", "--no-tty", "--armor"}
	if !forEncrypt && len(password) > 0 {
		args = append(args, "--pinentry-mode", "loopback", "--passphrase-fd", "0")
	}
	args = append(args, exportFlag)
	if keyQuery != "" {
		args = append(args, "--", keyQuery)
	}

	cmd := exec.Command(gpgBin, args...)
	var stdout, stderr bytes.Buffer
	defer func() {
		cryptfs.Clear(stdout.Bytes())
	}()
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if !forEncrypt && len(password) > 0 {
		cmd.Stdin = bytes.NewReader(password)
	}
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("gpg keyring: gpg %s failed: %w (%s)", exportFlag, err, strings.TrimSpace(stderr.String()))
	}

	entities, err := readArmoredKeyRingAll(stdout.Bytes())
	if err != nil {
		return nil, fmt.Errorf("gpg keyring: parse exported keys: %w", err)
	}
	return entities, nil
}

// gpgPathArg converts a Windows drive path (e.g. C:\dir) to POSIX form
// (/c/dir) when invoking an MSYS2/Cygwin gpg binary such as Git for Windows'
// usr\bin\gpg.exe, leaving native Windows and Unix paths untouched.
func gpgPathArg(gpgBin, p string) string {
	if runtime.GOOS != "windows" {
		return p
	}
	lowerBin := strings.ToLower(filepath.ToSlash(gpgBin))
	if !strings.Contains(lowerBin, "/usr/bin/") {
		return p
	}
	if len(p) >= 3 && p[1] == ':' && (p[2] == '\\' || p[2] == '/') {
		return "/" + strings.ToLower(p[:1]) + strings.ReplaceAll(p[2:], "\\", "/")
	}
	return p
}

func selectKeyringEntity(entities openpgp.EntityList, keyQuery string) (*openpgp.Entity, error) {
	if len(entities) == 0 {
		return nil, errors.New("gpg keyring: no keys found")
	}
	query := strings.TrimSpace(keyQuery)
	if query == "" {
		if len(entities) == 1 {
			return entities[0], nil
		}
		return nil, fmt.Errorf("gpg keyring contains %d keys; specify one with -gpg-key", len(entities))
	}

	var matches []*openpgp.Entity
	for _, entity := range entities {
		if entityMatchesQuery(entity, query) {
			matches = append(matches, entity)
		}
	}
	switch len(matches) {
	case 0:
		return nil, fmt.Errorf("gpg keyring: no key matching %q", query)
	case 1:
		return matches[0], nil
	default:
		return nil, fmt.Errorf("gpg keyring: %d keys match %q; specify a more specific -gpg-key", len(matches), query)
	}
}

func entityMatchesQuery(entity *openpgp.Entity, query string) bool {
	if entity == nil {
		return false
	}
	qLower := strings.ToLower(query)
	qHex := strings.TrimPrefix(strings.ReplaceAll(qLower, " ", ""), "0x")

	if entity.PrimaryKey != nil && keyMatchesHex(fmt.Sprintf("%x", entity.PrimaryKey.Fingerprint), entity.PrimaryKey.KeyIdString(), entity.PrimaryKey.KeyIdShortString(), qHex) {
		return true
	}
	for _, sub := range entity.Subkeys {
		if sub.PublicKey != nil && keyMatchesHex(fmt.Sprintf("%x", sub.PublicKey.Fingerprint), sub.PublicKey.KeyIdString(), sub.PublicKey.KeyIdShortString(), qHex) {
			return true
		}
	}
	for _, ident := range entity.Identities {
		if ident == nil {
			continue
		}
		if strings.Contains(strings.ToLower(ident.Name), qLower) {
			return true
		}
		if ident.UserId != nil && (strings.Contains(strings.ToLower(ident.UserId.Email), qLower) || strings.Contains(strings.ToLower(ident.UserId.Id), qLower)) {
			return true
		}
	}
	return false
}

func keyMatchesHex(fingerprint, keyID, shortKeyID, qHex string) bool {
	if qHex == "" {
		return false
	}
	fp := strings.ToLower(fingerprint)
	if fp == qHex || (len(qHex) >= 8 && strings.HasSuffix(fp, qHex)) {
		return true
	}
	return strings.ToLower(keyID) == qHex || strings.ToLower(shortKeyID) == qHex
}

func armorEntityPublicKey(entity *openpgp.Entity) ([]byte, error) {
	return armorEncode(openpgp.PublicKeyType, func(w io.Writer) error {
		return entity.Serialize(w)
	})
}

func armorEntityPrivateKey(entity *openpgp.Entity) ([]byte, error) {
	return armorEncode(openpgp.PrivateKeyType, func(w io.Writer) error {
		return serializeEntityPrivateWithoutSigning(w, entity)
	})
}

// serializeEntityPrivateWithoutSigning writes entity's private primary key and
// subkeys while preserving public-only subkeys (PrivateKey == nil) as public
// packets, avoiding the nil-pointer dereference in go-crypto's
// Entity.SerializePrivateWithoutSigning.
func serializeEntityPrivateWithoutSigning(w io.Writer, e *openpgp.Entity) error {
	if e == nil || e.PrivateKey == nil {
		return errors.New("openpgp: private key is missing")
	}
	if err := e.PrivateKey.Serialize(w); err != nil {
		return err
	}
	for _, revocation := range e.Revocations {
		if err := revocation.Serialize(w); err != nil {
			return err
		}
	}
	for _, directSignature := range e.Signatures {
		if err := directSignature.Serialize(w); err != nil {
			return err
		}
	}
	for _, ident := range e.Identities {
		if ident == nil || ident.UserId == nil {
			continue
		}
		if err := ident.UserId.Serialize(w); err != nil {
			return err
		}
		for _, sig := range ident.Signatures {
			if err := sig.Serialize(w); err != nil {
				return err
			}
		}
	}
	for _, subkey := range e.Subkeys {
		if subkey.PrivateKey != nil {
			if err := subkey.PrivateKey.Serialize(w); err != nil {
				return err
			}
		} else if subkey.PublicKey != nil {
			if err := subkey.PublicKey.Serialize(w); err != nil {
				return err
			}
		} else {
			continue
		}
		for _, revocation := range subkey.Revocations {
			if err := revocation.Serialize(w); err != nil {
				return err
			}
		}
		if subkey.Sig != nil {
			if err := subkey.Sig.Serialize(w); err != nil {
				return err
			}
		}
	}
	return nil
}

func armorEncode(blockType string, serialize func(io.Writer) error) ([]byte, error) {
	var buf bytes.Buffer
	w, err := armor.Encode(&buf, blockType, nil)
	if err != nil {
		return nil, err
	}
	if err := serialize(w); err != nil {
		return nil, err
	}
	if err := w.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}
