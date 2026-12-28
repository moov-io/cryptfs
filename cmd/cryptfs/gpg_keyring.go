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
	"strings"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/armor"

	"github.com/moov-io/cryptfs"
)

func openGPGKeyringCryptor(keyringPath, keyQuery, passwordFile string, forEncrypt bool) (cryptfs.Cryptor, error) {
	var password []byte
	if passwordFile != "" {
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

func readKeyringFile(path string) (openpgp.EntityList, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("gpg keyring: %w", err)
	}
	defer cryptfs.Clear(data)

	entities, err := openpgp.ReadArmoredKeyRing(bytes.NewReader(data))
	if err == nil {
		return entities, nil
	}
	entities, binErr := openpgp.ReadKeyRing(bytes.NewReader(data))
	if binErr != nil {
		return nil, fmt.Errorf("gpg keyring: read %s: %w", path, binErr)
	}
	return entities, nil
}

func loadKeyringFromDir(dir, keyQuery string, password []byte, forEncrypt bool) (openpgp.EntityList, error) {
	ringName := "secring.gpg"
	exportFlag := "--export-secret-keys"
	if forEncrypt {
		ringName = "pubring.gpg"
		exportFlag = "--export"
	}

	ringPath := filepath.Join(dir, ringName)
	if _, err := os.Stat(ringPath); err == nil {
		return readKeyringFile(ringPath)
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("gpg keyring: %w", err)
	}

	gpgBin, err := exec.LookPath("gpg")
	if err != nil {
		return nil, fmt.Errorf("gpg keyring: %s not found and gpg binary is unavailable: %w", ringPath, err)
	}

	args := []string{"--homedir", dir, "--batch", "--no-tty", "--armor"}
	if !forEncrypt && len(password) > 0 {
		args = append(args, "--pinentry-mode", "loopback", "--passphrase-fd", "0")
	}
	args = append(args, exportFlag)
	if keyQuery != "" {
		args = append(args, keyQuery)
	}

	cmd := exec.Command(gpgBin, args...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if !forEncrypt && len(password) > 0 {
		cmd.Stdin = bytes.NewReader(password)
	}
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("gpg keyring: gpg %s failed: %w (%s)", exportFlag, err, strings.TrimSpace(stderr.String()))
	}
	defer cryptfs.Clear(stdout.Bytes())

	entities, err := openpgp.ReadArmoredKeyRing(bytes.NewReader(stdout.Bytes()))
	if err != nil {
		return nil, fmt.Errorf("gpg keyring: parse exported keys: %w", err)
	}
	return entities, nil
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
		return entity.SerializePrivateWithoutSigning(w, nil)
	})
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
