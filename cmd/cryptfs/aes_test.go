package main

import (
	"encoding/base64"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestOpenAESCryptorDoesNotPrintKey(t *testing.T) {
	r, w, err := os.Pipe()
	require.NoError(t, err)
	old := os.Stdout
	os.Stdout = w

	validKey := strings.Repeat("1", 16)
	cc, err := openAESCryptor(validKey)
	require.NoError(t, w.Close())
	os.Stdout = old
	require.NoError(t, err)
	require.NotNil(t, cc)

	out, err := io.ReadAll(r)
	require.NoError(t, err)
	require.NotContains(t, string(out), validKey)
	require.NotContains(t, string(out), "data:")
}

func TestAESCryptor(t *testing.T) {
	validKey := strings.Repeat("1", 16)

	// Open an AES cryptor that's in cleartext
	cc, err := openAESCryptor(validKey)
	require.NoError(t, err)
	require.NotNil(t, cc)

	// Open an AES cryptor that's base64 encoded
	base64key := base64.StdEncoding.EncodeToString([]byte(validKey))
	cc, err = openAESCryptor(fmt.Sprintf("base64:%s", base64key))
	require.NoError(t, err)
	require.NotNil(t, cc)

	// Open an AES cryptor that's in a file
	fd, err := os.CreateTemp("", "cryptfs-aes-*")
	require.NoError(t, err)
	_, err = fd.WriteString(validKey)
	require.NoError(t, err)
	cc, err = openAESCryptor(fd.Name())
	require.NoError(t, err)
	require.NotNil(t, cc)
	fd.Close()

	// Open an AES cryptfs that's in a file and base64 encoded
	fd, err = os.CreateTemp("", "cryptfs-aes-*")
	require.NoError(t, err)
	_, err = fd.WriteString(base64key)
	require.NoError(t, err)
	cc, err = openAESCryptor(fd.Name())
	require.NoError(t, err)
	require.NotNil(t, cc)
	fd.Close()
}

func TestAESCryptorErr(t *testing.T) {
	cc, err := openAESCryptor("/does/not/exist")
	require.Error(t, err)
	require.Nil(t, cc)
}

func writeAESKeyFile(t *testing.T, content []byte) string {
	path := filepath.Join(t.TempDir(), "aes.key")
	require.NoError(t, os.WriteFile(path, content, 0600))
	return path
}

func TestOpenAESCryptor_KeyFileTrailingNewline(t *testing.T) {
	key := strings.Repeat("1", 16)

	for _, suffix := range []string{"\n", "\r\n"} {
		cc, err := openAESCryptor(writeAESKeyFile(t, []byte(key+suffix)))
		require.NoError(t, err)
		require.NotNil(t, cc)
	}

	_, err := openAESCryptor(writeAESKeyFile(t, []byte(key+"\r")))
	require.ErrorContains(t, err, "invalid key size 17")

	// A 24-byte base64 encoded key in a file, without the prefix, is a raw AES-192 key.
	// A trailing newline makes 25 bytes, which is not a valid key length, so it is removed.
	encoded := base64.StdEncoding.EncodeToString([]byte(key))
	cc, err := openAESCryptor(writeAESKeyFile(t, []byte(encoded+"\n")))
	require.NoError(t, err)
	require.NotNil(t, cc)

	// base64: prefix in a key file with a trailing newline
	cc, err = openAESCryptor(writeAESKeyFile(t, []byte("base64:"+encoded+"\n")))
	require.NoError(t, err)
	require.NotNil(t, cc)
}

func TestOpenAESCryptor_BinaryKeyFileEndingInNewlineByte(t *testing.T) {
	// A raw 16-byte key can end with a newline byte. It must not be trimmed.
	binaryKey := append([]byte(strings.Repeat("k", 15)), '\n')
	path := writeAESKeyFile(t, binaryKey)

	data, err := readAESKey(path)
	require.NoError(t, err)
	require.Equal(t, binaryKey, data)

	cc, err := openAESCryptor(path)
	require.NoError(t, err)
	require.NotNil(t, cc)

	// 17 bytes that do not end with a newline stay invalid.
	_, err = openAESCryptor(writeAESKeyFile(t, []byte(strings.Repeat("k", 17))))
	require.ErrorContains(t, err, "invalid key size 17")
}

func TestSetupOutput_OwnerOnlyPermissions(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("file permissions are not supported on Windows")
	}

	dir := t.TempDir()

	created := filepath.Join(dir, "created.out")
	out := setupOutput(created)
	_, err := out.Write([]byte("plaintext"))
	require.NoError(t, err)
	require.NoError(t, out.Close())

	info, err := os.Stat(created)
	require.NoError(t, err)
	require.Equal(t, os.FileMode(0600), info.Mode().Perm())

	existing := filepath.Join(dir, "existing.out")
	require.NoError(t, os.WriteFile(existing, []byte("old content that is longer"), 0600))
	require.NoError(t, os.Chmod(existing, 0644))

	out = setupOutput(existing)
	_, err = out.Write([]byte("new"))
	require.NoError(t, err)
	require.NoError(t, out.Close())

	info, err = os.Stat(existing)
	require.NoError(t, err)
	require.Equal(t, os.FileMode(0600), info.Mode().Perm())

	bs, err := os.ReadFile(existing)
	require.NoError(t, err)
	require.Equal(t, "new", string(bs))
}

func TestSetupOutput_NonRegularFile(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("/dev/null is not available on Windows")
	}

	out := setupOutput(os.DevNull)
	n, err := out.Write([]byte("discarded"))
	require.NoError(t, err)
	require.Equal(t, len("discarded"), n)
	require.NoError(t, out.Close())
}

func TestSetupOutput_NamedPipeWithoutReader(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("named pipes are not supported on Windows")
	}

	path := filepath.Join(t.TempDir(), "fifo")
	if err := exec.Command("mkfifo", path).Run(); err != nil {
		t.Skipf("cannot create a named pipe: %v", err)
	}

	done := make(chan io.WriteCloser, 1)
	go func() {
		done <- setupOutput(path)
	}()

	select {
	case out := <-done:
		require.NoError(t, out.Close())
	case <-time.After(5 * time.Second):
		t.Fatal("setupOutput blocked on a named pipe with no reader")
	}
}
