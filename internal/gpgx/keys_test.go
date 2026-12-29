// Copyright 2020 The Moov Authors
// Use of this source code is governed by an Apache License
// license that can be found in the LICENSE file.

package gpgx

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

var (
	password = []byte("password")

	privateKeyPath = filepath.Join("testdata", "key.priv")
	publicKeyPath  = filepath.Join("testdata", "key.pub")
)

func TestGPG(t *testing.T) {
	// Encrypt
	pubKey, err := ReadArmoredKeyFile(publicKeyPath)
	require.NoError(t, err)
	msg, err := Encrypt([]byte("hello, world"), pubKey)
	require.NoError(t, err)
	if len(msg) == 0 {
		t.Error("empty encrypted message")
	}

	// Decrypt
	pass := append([]byte(nil), password...)
	privKey, err := ReadPrivateKeyFile(privateKeyPath, pass)
	require.NoError(t, err)
	require.Equal(t, password, pass)
	out, err := Decrypt(msg, privKey)
	require.NoError(t, err)
	require.Equal(t, "hello, world", string(out))

	// Decrypt
	fd, err := os.Open(privateKeyPath)
	require.NoError(t, err)
	privKey, err = ReadPrivateKey(fd, password)
	require.NoError(t, err)
	out, err = Decrypt(msg, privKey)
	require.NoError(t, err)
	require.Equal(t, "hello, world", string(out))
}

func TestGPGError(t *testing.T) {
	el, err := ReadArmoredKey(strings.NewReader("invalid"))
	require.Error(t, err)
	require.Empty(t, el)

	el, err = ReadArmoredKeyFile("invalid-path")
	require.Error(t, err)
	require.Empty(t, el)

	el, err = ReadPrivateKey(strings.NewReader("invalid"), []byte("password"))
	require.Error(t, err)
	require.Empty(t, el)

	el, err = ReadPrivateKeyFile("invalid-path", []byte("password"))
	require.Error(t, err)
	require.Empty(t, el)

	t.Run("invalid password", func(t *testing.T) {
		el, err = ReadPrivateKeyFile(filepath.Join("testdata", "key.priv"), []byte("invalid"))
		require.ErrorContains(t, err, "decrypting private key failed: openpgp: invalid data: private key checksum failure")
		require.Empty(t, el)
	})
}

func TestGPG__readMessageError(t *testing.T) {
	bs, err := readMessage([]byte("invalid"), nil)
	require.Error(t, err)
	require.Empty(t, bs)
}

// gpg --export-secret-subkeys writes a GNU dummy packet in place of the offline primary key.
func TestReadPrivateKey_OfflinePrimaryKey(t *testing.T) {
	gpgBin, err := exec.LookPath("gpg")
	if err != nil {
		t.Skip("gpg is not installed")
	}
	home, err := os.MkdirTemp("", "gh")
	require.NoError(t, err)
	require.NoError(t, os.Chmod(home, 0700))
	toGPGPath := func(bin, p string) string {
		if runtime.GOOS == "windows" && strings.Contains(strings.ToLower(filepath.ToSlash(bin)), "/usr/bin/") &&
			len(p) >= 3 && p[1] == ':' && (p[2] == '\\' || p[2] == '/') {
			return "/" + strings.ToLower(p[:1]) + strings.ReplaceAll(p[2:], "\\", "/")
		}
		return p
	}
	gpgHome := toGPGPath(gpgBin, home)
	t.Cleanup(func() {
		if gpgconfBin, lookErr := exec.LookPath("gpgconf"); lookErr == nil {
			_ = exec.Command(gpgconfBin, "--homedir", toGPGPath(gpgconfBin, home), "--kill", "all").Run()
		}
		_ = os.RemoveAll(home)
	})
	gpg := func(args ...string) []byte {
		t.Helper()
		full := append([]string{"--homedir", gpgHome, "--batch", "--no-tty", "--quiet",
			"--pinentry-mode", "loopback", "--passphrase", "secret", "--armor"}, args...)
		cmd := exec.Command(gpgBin, full...)
		var stderr bytes.Buffer
		cmd.Stderr = &stderr
		out, runErr := cmd.Output()
		require.NoError(t, runErr, "gpg %v failed: %s", args, stderr.String())
		return out
	}
	gpg("--quick-gen-key", "Sub <sub@example.com>", "future-default", "default", "never")
	pub := gpg("--export")
	sub := gpg("--export-secret-subkeys")

	pubKeys, err := ReadArmoredKey(bytes.NewReader(pub))
	require.NoError(t, err)
	enc, err := Encrypt([]byte("hello"), pubKeys)
	require.NoError(t, err)

	keys, err := ReadPrivateKey(strings.NewReader(string(sub)), []byte("secret"))
	require.NoError(t, err)
	dec, err := Decrypt(enc, keys)
	require.NoError(t, err)
	require.Equal(t, "hello", string(dec))

	_, err = ReadPrivateKey(strings.NewReader(string(sub)), []byte("wrong"))
	require.Error(t, err)
}

func TestDecryptPrivateKey_RejectsDummyOnlyKey(t *testing.T) {
	t.Run("public-only key", func(t *testing.T) {
		pubKeys, err := ReadArmoredKeyFile(publicKeyPath)
		require.NoError(t, err)
		_, err = decryptPrivateKey(pubKeys, nil)
		require.ErrorContains(t, err, "no usable private key material found")
		_, err = decryptPrivateKey(pubKeys, password)
		require.ErrorContains(t, err, "no usable private key material found")
	})

	t.Run("dummy primary with no usable subkeys", func(t *testing.T) {
		gpgBin, err := exec.LookPath("gpg")
		if err != nil {
			t.Skip("gpg is not installed")
		}
		home, err := os.MkdirTemp("", "gh")
		require.NoError(t, err)
		require.NoError(t, os.Chmod(home, 0700))
		toGPGPath := func(bin, p string) string {
			if runtime.GOOS == "windows" && strings.Contains(strings.ToLower(filepath.ToSlash(bin)), "/usr/bin/") &&
				len(p) >= 3 && p[1] == ':' && (p[2] == '\\' || p[2] == '/') {
				return "/" + strings.ToLower(p[:1]) + strings.ReplaceAll(p[2:], "\\", "/")
			}
			return p
		}
		gpgHome := toGPGPath(gpgBin, home)
		t.Cleanup(func() {
			if gpgconfBin, lookErr := exec.LookPath("gpgconf"); lookErr == nil {
				_ = exec.Command(gpgconfBin, "--homedir", toGPGPath(gpgconfBin, home), "--kill", "all").Run()
			}
			_ = os.RemoveAll(home)
		})
		gpg := func(args ...string) []byte {
			t.Helper()
			full := append([]string{"--homedir", gpgHome, "--batch", "--no-tty", "--quiet",
				"--pinentry-mode", "loopback", "--passphrase", "secret", "--armor"}, args...)
			cmd := exec.Command(gpgBin, full...)
			var stderr bytes.Buffer
			cmd.Stderr = &stderr
			out, runErr := cmd.Output()
			require.NoError(t, runErr, "gpg %v failed: %s", args, stderr.String())
			return out
		}
		gpg("--quick-gen-key", "Dummy <dummy@example.com>", "future-default", "default", "never")
		sub := gpg("--export-secret-subkeys")

		dummyOnly, err := ReadArmoredKey(bytes.NewReader(sub))
		require.NoError(t, err)
		require.True(t, dummyOnly[0].PrivateKey.Dummy())
		dummyOnly[0].Subkeys = nil

		_, err = decryptPrivateKey(dummyOnly, nil)
		require.ErrorContains(t, err, "no usable private key material found")
		_, err = decryptPrivateKey(dummyOnly, []byte("secret"))
		require.ErrorContains(t, err, "no usable private key material found")
	})
}
