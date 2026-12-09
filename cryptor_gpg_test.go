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

package cryptfs

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"testing"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/armor"
	"github.com/ProtonMail/go-crypto/openpgp/packet"
	"github.com/stretchr/testify/require"

	"github.com/moov-io/cryptfs/internal/gpgx"
)

func TestCryptorGPG(t *testing.T) {
	ee, err := NewGPGEncryptorFile(filepath.Join("internal", "gpgx", "testdata", "key.pub"))
	require.NoError(t, err)

	dd, err := NewGPGDecryptorFile(filepath.Join("internal", "gpgx", "testdata", "key.priv"), []byte("password"))
	require.NoError(t, err)

	enc, err := ee.encrypt([]byte("hello, world"))
	require.NoError(t, err)

	dec1, err := dd.decrypt(enc)
	require.NoError(t, err)
	require.Equal(t, "hello, world", string(dec1))

	dec2, err := dd.decrypt(enc)
	require.NoError(t, err)
	require.Equal(t, "hello, world", string(dec2))
}

func TestCryptorGPG2(t *testing.T) {
	dir := filepath.Join("internal", "gpgx", "testdata")

	pubKey, err := os.Open(filepath.Join(dir, "key.pub"))
	require.NoError(t, err)
	cc, err := NewGPGEncryptor(pubKey)
	require.NoError(t, err)
	require.NotNil(t, cc)

	privKey, err := os.Open(filepath.Join(dir, "key.priv"))
	require.NoError(t, err)
	cc, err = NewGPGDecryptor(privKey, []byte("password"))
	require.NoError(t, err)
	require.NotNil(t, cc)
}

func TestCryptorGPGError(t *testing.T) {
	ee, err := NewGPGEncryptorFile("invalid-path")
	require.Error(t, err)
	require.Nil(t, ee)

	ee = &GPGCryptor{}
	bs, err := ee.encrypt([]byte("hello, world"))
	require.Error(t, err)
	require.Len(t, bs, 0)

	dd, err := NewGPGDecryptorFile("invalid-path", []byte("password"))
	require.Error(t, err)
	require.Nil(t, dd)

	dd = &GPGCryptor{}
	bs, err = dd.decrypt([]byte("hello, world"))
	require.Error(t, err)
	require.Len(t, bs, 0)
}

func gpgTestKeys(t *testing.T) (openpgp.EntityList, openpgp.EntityList, Cryptor) {
	t.Helper()

	dir := filepath.Join("internal", "gpgx", "testdata")
	pub, err := gpgx.ReadArmoredKeyFile(filepath.Join(dir, "key.pub"))
	require.NoError(t, err)
	priv, err := gpgx.ReadPrivateKeyFile(filepath.Join(dir, "key.priv"), []byte("password"))
	require.NoError(t, err)
	cc, err := NewGPGCryptorFile(filepath.Join(dir, "key.pub"), filepath.Join(dir, "key.priv"), []byte("password"))
	require.NoError(t, err)
	return pub, priv, cc
}

func armorSignature(t *testing.T, raw []byte) []byte {
	t.Helper()

	var buf bytes.Buffer
	w, err := armor.Encode(&buf, "PGP SIGNATURE", nil)
	require.NoError(t, err)
	_, err = w.Write(raw)
	require.NoError(t, err)
	require.NoError(t, w.Close())
	return buf.Bytes()
}

func TestCryptorGPGCombinedKeys(t *testing.T) {
	pub, priv, cc := gpgTestKeys(t)
	plaintext := []byte("hello, world")

	attacker, err := openpgp.NewEntity("attacker", "", "attacker@example.com", nil)
	require.NoError(t, err)

	signedByAttacker, err := gpgx.Sign(plaintext, openpgp.EntityList{attacker})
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

	signedByKnown, err := gpgx.Sign(plaintext, priv)
	require.NoError(t, err)
	block, err := armor.Decode(bytes.NewReader(signedByKnown))
	require.NoError(t, err)
	raw, err := io.ReadAll(block.Body)
	require.NoError(t, err)
	tampered := bytes.Clone(raw)
	tampered[bytes.Index(tampered, plaintext)] ^= 0xff

	tests := []struct {
		name    string
		inner   []byte
		want    []byte
		wantErr string
	}{
		{name: "signed by configured key", inner: signedByKnown, want: plaintext},
		{name: "unsigned message", inner: unsigned.Bytes(), wantErr: "not signed by a known public key"},
		{name: "signed by unknown key", inner: signedByAttacker, wantErr: "not signed by a known public key"},
		{name: "tampered message", inner: armorSignature(t, tampered), wantErr: "signature verification error"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			enc, err := gpgx.Encrypt(tc.inner, pub)
			require.NoError(t, err)

			got, err := cc.(*GPGCryptor).decrypt(enc)
			if tc.wantErr != "" {
				require.ErrorContains(t, err, tc.wantErr)
				require.Nil(t, got)
				return
			}
			require.NoError(t, err)
			require.Equal(t, tc.want, got)
		})
	}
}

func TestCryptorGPGRoundtripCombinedKeys(t *testing.T) {
	_, _, cc := gpgTestKeys(t)

	enc, err := cc.(*GPGCryptor).encrypt([]byte("hello, world"))
	require.NoError(t, err)

	got, err := cc.(*GPGCryptor).decrypt(enc)
	require.NoError(t, err)
	require.Equal(t, []byte("hello, world"), got)
}

func TestCryptorGPGRoundtripCombinedKeysSigningSubkey(t *testing.T) {
	entity, err := openpgp.NewEntity("subkey", "", "subkey@example.com", nil)
	require.NoError(t, err)
	require.NoError(t, entity.AddSigningSubkey(nil))

	cc := &GPGCryptor{
		publicKeys:  openpgp.EntityList{entity},
		privateKeys: openpgp.EntityList{entity},
	}

	enc, err := cc.encrypt([]byte("hello, world"))
	require.NoError(t, err)

	got, err := cc.decrypt(enc)
	require.NoError(t, err)
	require.Equal(t, []byte("hello, world"), got)
}

func TestCryptorGPGPrivateKeyOnlyAcceptsUnsigned(t *testing.T) {
	dir := filepath.Join("internal", "gpgx", "testdata")
	ee, err := NewGPGEncryptorFile(filepath.Join(dir, "key.pub"))
	require.NoError(t, err)
	dd, err := NewGPGDecryptorFile(filepath.Join(dir, "key.priv"), []byte("password"))
	require.NoError(t, err)

	enc, err := ee.(*GPGCryptor).encrypt([]byte("hello, world"))
	require.NoError(t, err)

	got, err := dd.(*GPGCryptor).decrypt(enc)
	require.NoError(t, err)
	require.Equal(t, []byte("hello, world"), got)
}
