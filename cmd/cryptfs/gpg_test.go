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
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"testing"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/armor"
	"github.com/ProtonMail/go-crypto/openpgp/packet"
	"github.com/stretchr/testify/require"

	"github.com/moov-io/cryptfs/internal/gpgx"
)

var (
	testPublicKey  = filepath.Join("..", "..", "internal", "gpgx", "testdata", "key.pub")
	testPrivateKey = filepath.Join("..", "..", "internal", "gpgx", "testdata", "key.priv")
)

func setGPGFlags(t *testing.T, aes, pub, priv, passwordFile string) {
	t.Helper()

	prevAES, prevPub, prevPriv, prevPass := *flagAES, *flagGPGPublicKey, *flagGPGPrivateKey, *flagGPGPasswordFile
	t.Cleanup(func() {
		*flagAES, *flagGPGPublicKey, *flagGPGPrivateKey, *flagGPGPasswordFile = prevAES, prevPub, prevPriv, prevPass
	})
	*flagAES, *flagGPGPublicKey, *flagGPGPrivateKey, *flagGPGPasswordFile = aes, pub, priv, passwordFile
}

func writeTemp(t *testing.T, name string, data []byte) string {
	t.Helper()

	path := filepath.Join(t.TempDir(), name)
	require.NoError(t, os.WriteFile(path, data, 0600))
	return path
}

func generateKeyPair(t *testing.T, password string) (pubPath, privPath string) {
	t.Helper()

	entity, err := openpgp.NewEntity("other", "", "other@example.com", nil)
	require.NoError(t, err)
	if password != "" {
		require.NoError(t, entity.EncryptPrivateKeys([]byte(password), nil))
	}

	armored := func(blockType string, serialize func(w io.Writer) error) []byte {
		var buf bytes.Buffer
		w, err := armor.Encode(&buf, blockType, nil)
		require.NoError(t, err)
		require.NoError(t, serialize(w))
		require.NoError(t, w.Close())
		return buf.Bytes()
	}

	pub := armored(openpgp.PublicKeyType, func(w io.Writer) error { return entity.Serialize(w) })
	priv := armored(openpgp.PrivateKeyType, func(w io.Writer) error { return entity.SerializePrivateWithoutSigning(w, nil) })
	return writeTemp(t, "other.pub", pub), writeTemp(t, "other.priv", priv)
}

func roundtrip(t *testing.T, plaintext []byte) ([]byte, error) {
	t.Helper()

	input := writeTemp(t, "plain.txt", plaintext)
	cc, err := setupCryptfs()
	require.NoError(t, err)
	enc, err := encrypt(cc, input)
	require.NoError(t, err)
	require.NotContains(t, string(enc), "hello, gpg")

	return decrypt(cc, writeTemp(t, "enc.txt", enc))
}

func TestGPG_Roundtrip(t *testing.T) {
	passwordFile := writeTemp(t, "password", []byte("password\n"))

	tests := []struct {
		name           string
		base64         bool
		unprotectedKey bool
	}{
		{name: "public and private key"},
		{name: "base64", base64: true},
		{name: "key without password", unprotectedKey: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if tc.base64 {
				prev := *flagBase64
				t.Cleanup(func() { *flagBase64 = prev })
				*flagBase64 = true
			}

			pub, priv, pass := testPublicKey, testPrivateKey, passwordFile
			if tc.unprotectedKey {
				pub, priv = generateKeyPair(t, "")
				pass = ""
			}
			setGPGFlags(t, "", pub, priv, pass)

			dec, err := roundtrip(t, []byte("hello, gpg"))
			require.NoError(t, err)
			require.Equal(t, "hello, gpg", string(dec))
		})
	}

	t.Run("separate encrypt and decrypt invocations", func(t *testing.T) {
		input := writeTemp(t, "plain.txt", []byte("hello, gpg"))

		setGPGFlags(t, "", testPublicKey, "", "")
		cc, err := setupCryptfs()
		require.NoError(t, err)
		enc, err := encrypt(cc, input)
		require.NoError(t, err)
		require.Contains(t, string(enc), "BEGIN PGP MESSAGE")

		setGPGFlags(t, "", "", testPrivateKey, passwordFile)
		cc, err = setupCryptfs()
		require.NoError(t, err)
		dec, err := decrypt(cc, writeTemp(t, "enc.txt", enc))
		require.NoError(t, err)
		require.Equal(t, "hello, gpg", string(dec))
	})
}

func TestGPG_PasswordFromStdin(t *testing.T) {
	r, w, err := os.Pipe()
	require.NoError(t, err)
	_, err = w.WriteString("password\r\n")
	require.NoError(t, err)
	require.NoError(t, w.Close())

	prev := os.Stdin
	t.Cleanup(func() { os.Stdin = prev })
	os.Stdin = r

	setGPGFlags(t, "", testPublicKey, testPrivateKey, "-")
	dec, err := roundtrip(t, []byte("hello, gpg"))
	require.NoError(t, err)
	require.Equal(t, "hello, gpg", string(dec))
}

func TestGPG_Errors(t *testing.T) {
	passwordFile := writeTemp(t, "password", []byte("password"))
	wrongPasswordFile := writeTemp(t, "wrong", []byte("nope"))
	missing := filepath.Join(t.TempDir(), "missing")

	cases := []struct {
		name    string
		aes     string
		pub     string
		priv    string
		pass    string
		wantErr string
		wantIs  error
	}{
		{name: "missing public key", pub: missing, wantIs: fs.ErrNotExist},
		{name: "missing private key", priv: missing, pass: passwordFile, wantIs: fs.ErrNotExist},
		{name: "missing public key with private key", pub: missing, priv: testPrivateKey, pass: passwordFile, wantIs: fs.ErrNotExist},
		{name: "missing password file", priv: testPrivateKey, pass: missing, wantErr: "GPG password"},
		{name: "wrong password", priv: testPrivateKey, pass: wrongPasswordFile, wantErr: "decrypting private key failed"},
		{name: "password without private key", pub: testPublicKey, pass: passwordFile, wantErr: "requires -gpg-private-key"},
		{name: "aes with public key", aes: "1234567887654321", pub: testPublicKey, wantErr: "conflicting keys"},
		{name: "aes with private key", aes: "1234567887654321", priv: testPrivateKey, pass: passwordFile, wantErr: "conflicting keys"},
		{name: "password with no keys", pass: passwordFile, wantErr: "requires -gpg-private-key"},
		{name: "aes with password only", aes: "1234567887654321", pass: passwordFile, wantErr: "conflicting keys"},
		{name: "public key file is garbage", pub: writeTemp(t, "garbage", []byte("not a key")), wantErr: "no armored data found"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			setGPGFlags(t, tc.aes, tc.pub, tc.priv, tc.pass)

			cc, err := setupCryptfs()
			require.Error(t, err)
			if tc.wantErr != "" {
				require.ErrorContains(t, err, tc.wantErr)
			}
			if tc.wantIs != nil {
				require.ErrorIs(t, err, tc.wantIs)
			}
			require.Nil(t, cc)
		})
	}
}

func TestGPG_WrongKey(t *testing.T) {
	otherPub, otherPriv := generateKeyPair(t, "other-password")
	otherPassword := writeTemp(t, "other-password", []byte("other-password"))
	input := writeTemp(t, "plain.txt", []byte("hello, gpg"))

	setGPGFlags(t, "", testPublicKey, "", "")
	cc, err := setupCryptfs()
	require.NoError(t, err)
	enc, err := encrypt(cc, input)
	require.NoError(t, err)
	encrypted := writeTemp(t, "enc.txt", enc)

	setGPGFlags(t, "", "", otherPriv, otherPassword)
	cc, err = setupCryptfs()
	require.NoError(t, err)
	dec, err := decrypt(cc, encrypted)
	require.ErrorContains(t, err, "gpg: failed to decrypt data")
	require.Empty(t, dec)

	setGPGFlags(t, "", otherPub, "", "")
	cc, err = setupCryptfs()
	require.NoError(t, err)
	_, err = decrypt(cc, encrypted)
	require.ErrorContains(t, err, "missing private keys")
}

func TestGPG_WrongDirection(t *testing.T) {
	passwordFile := writeTemp(t, "password", []byte("password"))
	input := writeTemp(t, "plain.txt", []byte("hello, gpg"))

	setGPGFlags(t, "", "", testPrivateKey, passwordFile)
	cc, err := setupCryptfs()
	require.NoError(t, err)
	_, err = encrypt(cc, input)
	require.ErrorContains(t, err, "missing public keys")
}

func TestGPG_CombinedKeysRejectUnsignedFile(t *testing.T) {
	passwordFile := writeTemp(t, "password", []byte("password"))
	plaintext := []byte("hello, gpg")

	pub, err := gpgx.ReadArmoredKeyFile(testPublicKey)
	require.NoError(t, err)

	var unsigned bytes.Buffer
	aw, err := armor.Encode(&unsigned, "PGP SIGNATURE", nil)
	require.NoError(t, err)
	lw, err := packet.SerializeLiteral(aw, false, "", 0)
	require.NoError(t, err)
	_, err = lw.Write(plaintext)
	require.NoError(t, err)
	require.NoError(t, lw.Close())
	require.NoError(t, aw.Close())

	enc, err := gpgx.Encrypt(unsigned.Bytes(), pub)
	require.NoError(t, err)

	setGPGFlags(t, "", testPublicKey, testPrivateKey, passwordFile)
	cc, err := setupCryptfs()
	require.NoError(t, err)
	dec, err := decrypt(cc, writeTemp(t, "enc.txt", enc))
	require.ErrorContains(t, err, "not signed by a known public key")
	require.Nil(t, dec)
}
