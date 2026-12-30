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
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/stretchr/testify/require"
)

func setGPGKeyringFlags(t *testing.T, aes, pub, priv, pass, keyring, key string) {
	t.Helper()

	prevAES, prevPub, prevPriv, prevPass := *flagAES, *flagGPGPublicKey, *flagGPGPrivateKey, *flagGPGPasswordFile
	prevKeyring, prevKey := *flagGPGKeyring, *flagGPGKey
	t.Cleanup(func() {
		*flagAES, *flagGPGPublicKey, *flagGPGPrivateKey, *flagGPGPasswordFile = prevAES, prevPub, prevPriv, prevPass
		*flagGPGKeyring, *flagGPGKey = prevKeyring, prevKey
	})
	*flagAES, *flagGPGPublicKey, *flagGPGPrivateKey, *flagGPGPasswordFile = aes, pub, priv, pass
	*flagGPGKeyring, *flagGPGKey = keyring, key
}

func newTestEntity(t *testing.T, name, email, password string) *openpgp.Entity {
	t.Helper()

	entity, err := openpgp.NewEntity(name, "", email, nil)
	require.NoError(t, err)
	if password != "" {
		require.NoError(t, entity.EncryptPrivateKeys([]byte(password), nil))
	}
	return entity
}

func writeBinaryKeyring(t *testing.T, path string, entities []*openpgp.Entity, private bool) {
	t.Helper()

	var buf bytes.Buffer
	for _, e := range entities {
		if private {
			require.NoError(t, e.SerializePrivateWithoutSigning(&buf, nil))
		} else {
			require.NoError(t, e.Serialize(&buf))
		}
	}
	require.NoError(t, os.WriteFile(path, buf.Bytes(), 0600))
}

func TestGPGKeyring_Roundtrip(t *testing.T) {
	tests := []struct {
		name     string
		password string
		useStdin bool
	}{
		{name: "unprotected key"},
		{name: "password from file", password: "secret\n"},
		{name: "password from stdin", password: "secret\r\n", useStdin: true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			rawPass := ""
			if tc.password != "" {
				rawPass = "secret"
			}
			entity := newTestEntity(t, "Alice", "alice@example.com", rawPass)
			home := t.TempDir()
			writeBinaryKeyring(t, filepath.Join(home, "pubring.gpg"), []*openpgp.Entity{entity}, false)
			writeBinaryKeyring(t, filepath.Join(home, "secring.gpg"), []*openpgp.Entity{entity}, true)

			passFlag := ""
			if tc.password != "" && !tc.useStdin {
				passFlag = writeTemp(t, "pass.txt", []byte(tc.password))
			} else if tc.useStdin {
				r, w, err := os.Pipe()
				require.NoError(t, err)
				_, err = w.WriteString(tc.password)
				require.NoError(t, err)
				require.NoError(t, w.Close())
				prev := os.Stdin
				t.Cleanup(func() { os.Stdin = prev })
				os.Stdin = r
				passFlag = "-"
			}

			input := writeTemp(t, "plain.txt", []byte("hello, keyring"))

			setGPGKeyringFlags(t, "", "", "", "", home, "")
			encFS, err := setupCryptfsForAction(true)
			require.NoError(t, err)
			enc, err := encrypt(encFS, input)
			require.NoError(t, err)
			require.Contains(t, string(enc), "BEGIN PGP MESSAGE")

			setGPGKeyringFlags(t, "", "", "", passFlag, home, "")
			decFS, err := setupCryptfsForAction(false)
			require.NoError(t, err)
			dec, err := decrypt(decFS, writeTemp(t, "enc.txt", enc))
			require.NoError(t, err)
			require.Equal(t, "hello, keyring", string(dec))
		})
	}
}

func TestGPGKeyring_SelectionAndGNUPGHOME(t *testing.T) {
	alice := newTestEntity(t, "Alice", "alice@example.com", "")
	bob := newTestEntity(t, "Bob", "bob@example.com", "")
	home := t.TempDir()
	writeBinaryKeyring(t, filepath.Join(home, "pubring.gpg"), []*openpgp.Entity{alice, bob}, false)
	writeBinaryKeyring(t, filepath.Join(home, "secring.gpg"), []*openpgp.Entity{alice, bob}, true)
	t.Setenv("GNUPGHOME", home)

	aliceFP := fmt.Sprintf("%x", alice.PrimaryKey.Fingerprint)
	bobShort := bob.PrimaryKey.KeyIdShortString()

	input := writeTemp(t, "plain.txt", []byte("targeted"))
	for _, tc := range []struct {
		name     string
		keyring  string
		selector string
		target   *openpgp.Entity
	}{
		{name: "email via GNUPGHOME", keyring: "", selector: "alice@example.com", target: alice},
		{name: "full fingerprint via dir", keyring: home, selector: aliceFP, target: alice},
		{name: "short key ID via file", keyring: filepath.Join(home, "pubring.gpg"), selector: bobShort, target: bob},
	} {
		t.Run(tc.name, func(t *testing.T) {
			setGPGKeyringFlags(t, "", "", "", "", tc.keyring, tc.selector)
			encFS, err := setupCryptfsForAction(true)
			require.NoError(t, err)
			enc, err := encrypt(encFS, input)
			require.NoError(t, err)

			// Decrypt using the explicit secring file and matching full fingerprint.
			decSel := fmt.Sprintf("%x", tc.target.PrimaryKey.Fingerprint)
			setGPGKeyringFlags(t, "", "", "", "", filepath.Join(home, "secring.gpg"), decSel)
			decFS, err := setupCryptfsForAction(false)
			require.NoError(t, err)
			dec, err := decrypt(decFS, writeTemp(t, "enc.txt", enc))
			require.NoError(t, err)
			require.Equal(t, "targeted", string(dec))
		})
	}
}

func TestGPGKeyring_Errors(t *testing.T) {
	alice := newTestEntity(t, "Alice", "alice@example.com", "")
	alice2 := newTestEntity(t, "Alice Two", "alice2@example.com", "")
	home := t.TempDir()
	writeBinaryKeyring(t, filepath.Join(home, "pubring.gpg"), []*openpgp.Entity{alice, alice2}, false)
	missing := filepath.Join(t.TempDir(), "does-not-exist")

	cases := []struct {
		name    string
		aes     string
		pub     string
		keyring string
		key     string
		wantErr string
	}{
		{name: "aes conflict", aes: "1234567887654321", keyring: home, wantErr: "conflicting keys"},
		{name: "gpg file flag conflict", pub: testPublicKey, keyring: home, wantErr: "conflicting GPG flags"},
		{name: "missing keyring", keyring: missing, wantErr: "gpg keyring:"},
		{name: "multiple keys without selector", keyring: home, wantErr: "specify one with -gpg-key"},
		{name: "ambiguous selector", keyring: home, key: "alice", wantErr: "2 keys match"},
		{name: "no matching key", keyring: home, key: "charlie@example.com", wantErr: "no key matching"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			setGPGKeyringFlags(t, tc.aes, tc.pub, "", "", tc.keyring, tc.key)
			cc, err := setupCryptfsForAction(true)
			require.Error(t, err)
			require.ErrorContains(t, err, tc.wantErr)
			require.Nil(t, cc)
		})
	}
}

func TestGPGKeyring_EncryptIgnoresPasswordFile(t *testing.T) {
	entity := newTestEntity(t, "Alice", "alice@example.com", "secret")
	home := t.TempDir()
	writeBinaryKeyring(t, filepath.Join(home, "pubring.gpg"), []*openpgp.Entity{entity}, false)
	input := writeTemp(t, "plain.txt", []byte("no password needed for encrypt"))

	// Missing password file must not fail encryption.
	setGPGKeyringFlags(t, "", "", "", filepath.Join(t.TempDir(), "missing-pass.txt"), home, "")
	encFS, err := setupCryptfsForAction(true)
	require.NoError(t, err)
	enc, err := encrypt(encFS, input)
	require.NoError(t, err)
	require.Contains(t, string(enc), "BEGIN PGP MESSAGE")

	// Stdin password flag ('-') must not block reading from an unclosed pipe during encryption.
	r, w, err := os.Pipe()
	require.NoError(t, err)
	prev := os.Stdin
	os.Stdin = r
	t.Cleanup(func() {
		os.Stdin = prev
		_ = r.Close()
		_ = w.Close()
	})
	setGPGKeyringFlags(t, "", "", "", "-", home, "")
	encFS2, err := setupCryptfsForAction(true)
	require.NoError(t, err)
	enc2, err := encrypt(encFS2, input)
	require.NoError(t, err)
	require.Contains(t, string(enc2), "BEGIN PGP MESSAGE")
}

func TestGPGKeyring_ConcatenatedArmoredBlocks(t *testing.T) {
	alice := newTestEntity(t, "Alice", "alice@example.com", "")
	bob := newTestEntity(t, "Bob", "bob@example.com", "")

	alicePub, err := armorEntityPublicKey(alice)
	require.NoError(t, err)
	bobPub, err := armorEntityPublicKey(bob)
	require.NoError(t, err)
	alicePriv, err := armorEntityPrivateKey(alice)
	require.NoError(t, err)
	bobPriv, err := armorEntityPrivateKey(bob)
	require.NoError(t, err)

	dir := t.TempDir()
	pubPath := filepath.Join(dir, "pub.asc")
	privPath := filepath.Join(dir, "sec.asc")
	require.NoError(t, os.WriteFile(pubPath, append(append([]byte{}, alicePub...), append([]byte("\n"), bobPub...)...), 0600))
	require.NoError(t, os.WriteFile(privPath, append(append([]byte{}, alicePriv...), append([]byte("\n"), bobPriv...)...), 0600))

	// Without -gpg-key, both entities must be detected and rejected as ambiguous.
	setGPGKeyringFlags(t, "", "", "", "", pubPath, "")
	_, err = setupCryptfsForAction(true)
	require.Error(t, err)
	require.ErrorContains(t, err, "contains 2 keys")

	// Selecting Bob must encrypt and decrypt cleanly.
	input := writeTemp(t, "plain.txt", []byte("for bob only"))
	setGPGKeyringFlags(t, "", "", "", "", pubPath, "bob@example.com")
	encFS, err := setupCryptfsForAction(true)
	require.NoError(t, err)
	enc, err := encrypt(encFS, input)
	require.NoError(t, err)

	setGPGKeyringFlags(t, "", "", "", "", privPath, "bob@example.com")
	decFS, err := setupCryptfsForAction(false)
	require.NoError(t, err)
	dec, err := decrypt(decFS, writeTemp(t, "enc.txt", enc))
	require.NoError(t, err)
	require.Equal(t, "for bob only", string(dec))
}

func TestGPGKeyring_PublicOnlySubkeyDoesNotPanic(t *testing.T) {
	entity := newTestEntity(t, "Mixed", "mixed@example.com", "")
	require.Len(t, entity.Subkeys, 1)
	require.NoError(t, entity.AddSigningSubkey(nil))
	require.Len(t, entity.Subkeys, 2)

	// Mark the signing subkey public-only (PrivateKey == nil) while keeping the
	// encryption subkey's private key intact.
	entity.Subkeys[1].PrivateKey = nil

	armoredPub, err := armorEntityPublicKey(entity)
	require.NoError(t, err)
	armoredPriv, err := armorEntityPrivateKey(entity)
	require.NoError(t, err)

	dir := t.TempDir()
	pubPath := writeTemp(t, "mixed_pub.asc", armoredPub)
	privPath := filepath.Join(dir, "mixed_sec.asc")
	require.NoError(t, os.WriteFile(privPath, armoredPriv, 0600))

	input := writeTemp(t, "plain.txt", []byte("mixed subkeys"))
	setGPGKeyringFlags(t, "", "", "", "", pubPath, "mixed@example.com")
	encFS, err := setupCryptfsForAction(true)
	require.NoError(t, err)
	enc, err := encrypt(encFS, input)
	require.NoError(t, err)

	setGPGKeyringFlags(t, "", "", "", "", privPath, "mixed@example.com")
	decFS, err := setupCryptfsForAction(false)
	require.NoError(t, err)
	dec, err := decrypt(decFS, writeTemp(t, "enc.txt", enc))
	require.NoError(t, err)
	require.Equal(t, "mixed subkeys", string(dec))
}

func TestGPGKeyring_BinaryUserIDContainingArmorDelimiter(t *testing.T) {
	entity := newTestEntity(t, "Binary\n-----BEGIN PGP PUBLIC KEY BLOCK-----\nUser", "binary@example.com", "")
	path := filepath.Join(t.TempDir(), "pubring.gpg")
	writeBinaryKeyring(t, path, []*openpgp.Entity{entity}, false)

	entities, err := readKeyringFile(path)
	require.NoError(t, err)
	require.Len(t, entities, 1)
	require.Equal(t, entity.PrimaryKey.Fingerprint, entities[0].PrimaryKey.Fingerprint)
}

func TestGPGKeyring_ArmorHeaderContainingEndDelimiter(t *testing.T) {
	entity := newTestEntity(t, "Header", "header@example.com", "")
	pub, err := armorEntityPublicKey(entity)
	require.NoError(t, err)
	priv, err := armorEntityPrivateKey(entity)
	require.NoError(t, err)

	// Split armor headers so secret scanners do not flag this test fixture text.
	privBegin := "-----BEGIN " + "PGP PRIVATE KEY BLOCK-----"
	privEnd := "-----END " + "PGP PRIVATE KEY BLOCK-----"
	pubBegin := "-----BEGIN PGP PUBLIC KEY BLOCK-----"
	pubEnd := "-----END PGP PUBLIC KEY BLOCK-----"

	pubWithComment := strings.Replace(
		string(pub),
		pubBegin+"\n",
		pubBegin+"\nComment: copy through "+pubEnd+"\n",
		1,
	)
	privWithComment := strings.Replace(
		string(priv),
		privBegin+"\n",
		privBegin+"\nComment: copy through "+privEnd+"\n",
		1,
	)

	pubPath := writeTemp(t, "pub_hdr.asc", []byte(pubWithComment))
	privPath := writeTemp(t, "priv_hdr.asc", []byte(privWithComment))

	input := writeTemp(t, "plain.txt", []byte("armor header edge case"))
	setGPGKeyringFlags(t, "", "", "", "", pubPath, "")
	encFS, err := setupCryptfsForAction(true)
	require.NoError(t, err)
	enc, err := encrypt(encFS, input)
	require.NoError(t, err)

	setGPGKeyringFlags(t, "", "", "", "", privPath, "")
	decFS, err := setupCryptfsForAction(false)
	require.NoError(t, err)
	dec, err := decrypt(decFS, writeTemp(t, "enc.txt", enc))
	require.NoError(t, err)
	require.Equal(t, "armor header edge case", string(dec))
}

func TestSplitArmoredBlocks_RejectsMismatchedOrNestedDelimiters(t *testing.T) {
	e1 := newTestEntity(t, "One", "one@example.com", "")
	e2 := newTestEntity(t, "Two", "two@example.com", "")
	pub1, err := armorEntityPublicKey(e1)
	require.NoError(t, err)
	pub2, err := armorEntityPublicKey(e2)
	require.NoError(t, err)

	pubEnd := "-----END PGP PUBLIC KEY BLOCK-----"
	wrongEnd := "-----END " + "PGP PRIVATE KEY BLOCK-----"

	combinedLF := string(pub1) + "\n" + string(pub2)
	combinedCRLF := strings.ReplaceAll(combinedLF, "\n", "\r\n")

	t.Run("valid concatenated blocks LF and CRLF", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			data string
		}{
			{name: "LF", data: combinedLF},
			{name: "CRLF", data: combinedCRLF},
		} {
			t.Run(tc.name, func(t *testing.T) {
				entities, readErr := readArmoredKeyRingAll([]byte(tc.data))
				require.NoError(t, readErr)
				require.Len(t, entities, 2)
			})
		}
	})

	t.Run("mismatched end delimiter LF and CRLF", func(t *testing.T) {
		badLF := strings.Replace(combinedLF, pubEnd, wrongEnd, 1)
		badCRLF := strings.Replace(combinedCRLF, pubEnd, wrongEnd, 1)
		for _, tc := range []struct {
			name string
			data string
		}{
			{name: "LF", data: badLF},
			{name: "CRLF", data: badCRLF},
		} {
			t.Run(tc.name, func(t *testing.T) {
				_, readErr := readKeyringFile(writeTemp(t, "bad.asc", []byte(tc.data)))
				require.ErrorContains(t, readErr, "mismatched armor end delimiter")
			})
		}
	})

	t.Run("missing blank line before next delimiter", func(t *testing.T) {
		// A malformed first block must not cause us to select only the second key.
		noSeparator := strings.Replace(combinedLF, "\n\n", "\n", 1)
		noEnd := strings.Replace(noSeparator, pubEnd+"\n", "", 1)
		for _, tc := range []struct {
			name string
			data string
		}{
			{"end", noSeparator},
			{"begin", noEnd},
			{"end CRLF", strings.ReplaceAll(noSeparator, "\n", "\r\n")},
			{"begin CRLF", strings.ReplaceAll(noEnd, "\n", "\r\n")},
		} {
			t.Run(tc.name, func(t *testing.T) {
				entities, readErr := readKeyringFile(writeTemp(t, "bad.asc", []byte(tc.data)))
				require.ErrorContains(t, readErr, "missing blank line after armor headers")
				require.Empty(t, entities)
			})
		}
	})

	t.Run("nested begin delimiter", func(t *testing.T) {
		nested := strings.Replace(combinedLF, pubEnd, "", 1)
		_, readErr := readArmoredKeyRingAll([]byte(nested))
		require.ErrorContains(t, readErr, "unexpected nested armor begin delimiter")
	})

	t.Run("unterminated block", func(t *testing.T) {
		truncated := strings.Replace(string(pub1), pubEnd, "", 1)
		_, readErr := readArmoredKeyRingAll([]byte(truncated))
		require.ErrorContains(t, readErr, "unterminated armor block")
	})
}

func tempGPGHome(t *testing.T) (string, func(passphrase string, args ...string) []byte) {
	t.Helper()
	gpgBin, err := exec.LookPath("gpg")
	if err != nil {
		t.Skip("gpg is not installed")
	}
	home, err := os.MkdirTemp("", "gh")
	require.NoError(t, err)
	require.NoError(t, os.Chmod(home, 0700))
	gpgHome := gpgPathArg(gpgBin, home)
	t.Cleanup(func() {
		if gpgconfBin, lookErr := exec.LookPath("gpgconf"); lookErr == nil {
			_ = exec.Command(gpgconfBin, "--homedir", gpgPathArg(gpgconfBin, home), "--kill", "all").Run()
		}
		_ = os.RemoveAll(home)
	})
	return home, func(passphrase string, args ...string) []byte {
		t.Helper()
		full := append([]string{"--homedir", gpgHome, "--batch", "--no-tty", "--quiet", "--pinentry-mode", "loopback", "--passphrase", passphrase}, args...)
		cmd := exec.Command(gpgBin, full...)
		var stderr bytes.Buffer
		cmd.Stderr = &stderr
		out, runErr := cmd.Output()
		require.NoError(t, runErr, "gpg %v failed: %s", args, stderr.String())
		return out
	}
}

// GnuPG 2.1+ imports secring.gpg into gpg-agent once and leaves the old file in
// place. Keys created later are never written to secring.gpg.
func TestGPGKeyring_KeyCreatedAfterSecringMigration(t *testing.T) {
	_, oldGPG := tempGPGHome(t)
	oldGPG("", "--quick-gen-key", "Old <old@example.com>", "rsa2048", "default", "never")

	home, gpg := tempGPGHome(t)
	require.NoError(t, os.WriteFile(filepath.Join(home, "pubring.gpg"), oldGPG("", "--export"), 0600))
	require.NoError(t, os.WriteFile(filepath.Join(home, "secring.gpg"), oldGPG("", "--export-secret-keys"), 0600))
	gpg("", "--list-secret-keys")
	require.FileExists(t, filepath.Join(home, ".gpg-v21-migrated"))
	gpg("", "--quick-gen-key", "New <new@example.com>", "future-default", "default", "never")

	setGPGKeyringFlags(t, "", "", "", "", home, "new@example.com")
	encFS, err := setupCryptfsForAction(true)
	require.NoError(t, err)
	enc, err := encrypt(encFS, writeTemp(t, "plain.txt", []byte("hello")))
	require.NoError(t, err)

	gpgBin, _ := exec.LookPath("gpg")
	encPath := writeTemp(t, "enc.txt", enc)
	require.Equal(t, "hello", string(gpg("", "--decrypt", gpgPathArg(gpgBin, encPath))))

	decFS, err := setupCryptfsForAction(false)
	require.NoError(t, err)
	dec, err := decrypt(decFS, encPath)
	require.NoError(t, err)
	require.Equal(t, "hello", string(dec))
}

func TestGPGKeyring_OfflinePrimaryKeySubkeyDecrypt(t *testing.T) {
	_, gpg := tempGPGHome(t)
	gpg("secret", "--quick-gen-key", "Sub <sub@example.com>", "future-default", "default", "never")
	pubPath := writeTemp(t, "sub_pub.asc", gpg("secret", "--armor", "--export"))
	subPath := writeTemp(t, "sub_sec.asc", gpg("secret", "--armor", "--export-secret-subkeys"))
	passPath := writeTemp(t, "sub_pass.txt", []byte("secret\n"))

	setGPGKeyringFlags(t, "", "", "", "", pubPath, "sub@example.com")
	encFS, err := setupCryptfsForAction(true)
	require.NoError(t, err)
	enc, err := encrypt(encFS, writeTemp(t, "plain.txt", []byte("offline primary")))
	require.NoError(t, err)

	setGPGKeyringFlags(t, "", "", "", passPath, subPath, "sub@example.com")
	decFS, err := setupCryptfsForAction(false)
	require.NoError(t, err)
	dec, err := decrypt(decFS, writeTemp(t, "enc.txt", enc))
	require.NoError(t, err)
	require.Equal(t, "offline primary", string(dec))
}
