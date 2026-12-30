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
	"encoding/base64"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"os"
	"strings"

	"github.com/moov-io/cryptfs"
)

var (
	flagDecrypt = flag.String("decrypt", "", "Filepath to load and attempt decryption")
	flagEncrypt = flag.String("encrypt", "", "Filepath to load and attempt encryption")
	flagOutput  = flag.String("output", "", "Optional filepath to write final contents into")
	flagVerbose = flag.Bool("verbose", false, "Enable verbose logging")

	// Coder flags
	flagBase64 = flag.Bool("base64", false, "Configure Base64 encoding")

	// Cryptor flags
	flagAES = flag.String("aes", "", strings.TrimSpace(`
Configure AES encryption with the specified key. Can also be a filepath.
Prefix value with 'base64:' to decode key. Defaults to the AES_KEY environment variable.
Prefer a key file. A key given on the command line is visible in the process list.
`))

	flagGPGPublicKey    = flag.String("gpg-public-key", "", "Filepath of an ASCII-armored GPG public key used to encrypt")
	flagGPGPrivateKey   = flag.String("gpg-private-key", "", "Filepath of an ASCII-armored GPG private key used to decrypt")
	flagGPGPasswordFile = flag.String("gpg-password-file", "", "Filepath of the GPG private key password. Use '-' to read it from stdin.")
	flagGPGKeyring      = flag.String("gpg-keyring", "", "Filepath of a GPG keyring file or home directory (defaults to GNUPGHOME or ~/.gnupg when -gpg-key is set)")
	flagGPGKey          = flag.String("gpg-key", "", "Key ID, fingerprint, or user ID substring to select from the GPG keyring")
)

func main() {
	flag.Parse()

	// Read AES_KEY after flag parsing so -help does not print the key.
	// An explicit empty -aes keeps AES unset while AES_KEY is in the environment.
	applyAESKeyFromEnv(aesFlagSet())

	// Determine what action to take
	var out []byte
	switch {
	case *flagDecrypt != "":
		cc, err := setupCryptfsForAction(false)
		if err != nil {
			log.Fatalf("ERROR creating cryptfs: %v", err)
		}
		out, err = decrypt(cc, *flagDecrypt)
		if err != nil {
			log.Fatalf("ERROR during decryption: %v", err)
		}

	case *flagEncrypt != "":
		cc, err := setupCryptfsForAction(true)
		if err != nil {
			log.Fatalf("ERROR creating cryptfs: %v", err)
		}
		out, err = encrypt(cc, *flagEncrypt)
		if err != nil {
			log.Fatalf("ERROR during encryption: %v", err)
		}

	default:
		log.Fatalf("ERROR: no action specified")
	}

	// Open the output only after the action succeeds, so that an error
	// does not truncate an existing output file.
	output := setupOutput(*flagOutput)
	defer output.Close()

	if _, err := output.Write(out); err != nil {
		log.Fatalf("ERROR writing output: %v", err)
	}
}

type nopCloser struct {
	io.Writer
}

func (nopCloser) Close() error {
	return nil
}

func setupOutput(flagValue string) io.WriteCloser {
	if flagValue == "" {
		return nopCloser{Writer: os.Stdout}
	}

	// Output files can contain decrypted plaintext, so limit access to the owner.
	// Open the file without truncating it first. Use O_RDWR, like os.Create, so that
	// a named pipe with no reader does not block in open. If the file exists and cannot be
	// restricted, stop before any of its content is lost.
	fd, err := os.OpenFile(flagValue, os.O_RDWR|os.O_CREATE, 0600)
	if err != nil {
		log.Fatalf("ERROR opening %s -- %v", flagValue, err)
	}
	info, err := fd.Stat()
	if err != nil {
		fd.Close()
		log.Fatalf("ERROR stating %s -- %v", flagValue, err)
	}
	// Only regular files have permissions and content to manage. Other targets,
	// such as /dev/null, a pipe or a terminal, are written as os.Create wrote them.
	if info.Mode().IsRegular() {
		if err := fd.Chmod(0600); err != nil {
			fd.Close()
			log.Fatalf("ERROR setting permissions on %s -- %v", flagValue, err)
		}
		if err := fd.Truncate(0); err != nil {
			fd.Close()
			log.Fatalf("ERROR truncating %s -- %v", flagValue, err)
		}
	}
	if *flagVerbose {
		log.Printf("DEBUG Preparing %s for output", fd.Name()) // #nosec G706
	}
	return fd
}

func aesFlagSet() bool {
	set := false
	flag.Visit(func(f *flag.Flag) {
		if f.Name == "aes" {
			set = true
		}
	})
	return set
}

func applyAESKeyFromEnv(flagSet bool) {
	if !flagSet {
		*flagAES = os.Getenv("AES_KEY")
	}
}

const base64EncodedPrefix = "base64:"

func setupCryptfs() (*cryptfs.FS, error) {
	return setupCryptfsForAction(*flagEncrypt != "")
}

func setupCryptfsForAction(forEncrypt bool) (*cryptfs.FS, error) {
	var cc cryptfs.Cryptor
	var err error

	useGPGFiles := *flagGPGPublicKey != "" || *flagGPGPrivateKey != ""
	useGPGKeyring := *flagGPGKeyring != "" || *flagGPGKey != ""
	useGPG := useGPGFiles || useGPGKeyring || *flagGPGPasswordFile != ""

	switch {
	case useGPG && *flagAES != "":
		return nil, errors.New("conflicting keys, use either -aes or the -gpg-* flags")
	case useGPGFiles && useGPGKeyring:
		return nil, errors.New("conflicting GPG flags, use either -gpg-public-key/-gpg-private-key or -gpg-keyring/-gpg-key")
	case useGPGKeyring:
		cc, err = openGPGKeyringCryptor(*flagGPGKeyring, *flagGPGKey, *flagGPGPasswordFile, forEncrypt)
	case useGPG:
		cc, err = openGPGCryptor(*flagGPGPublicKey, *flagGPGPrivateKey, *flagGPGPasswordFile)
	case *flagAES != "":
		cc, err = openAESCryptor(*flagAES)
	default:
		return nil, errors.New("no key specified, use -aes, -gpg-public-key, -gpg-private-key, -gpg-keyring, -gpg-key or set the AES_KEY environment variable")
	}
	if err != nil {
		return nil, err
	}

	fs, err := cryptfs.New(cc)
	if err != nil {
		return nil, err
	}

	switch {
	case *flagBase64:
		fs.SetCoder(cryptfs.Base64())
	}

	return fs, nil
}

func openAESCryptor(pathOrValue string) (*cryptfs.AESCryptor, error) {
	key, err := readAESKey(pathOrValue)
	if err != nil {
		return nil, fmt.Errorf("AES key decode: %v", err)
	}

	// Optionally decode base64 data
	if bytes.HasPrefix(key, []byte(base64EncodedPrefix)) {
		encoded := string(key[len(base64EncodedPrefix):])

		decoded, err := base64.StdEncoding.DecodeString(encoded)
		cryptfs.Clear(key)
		if err != nil {
			return nil, fmt.Errorf("decoding AES key: %v", err)
		}
		cc, err := cryptfs.NewAESCryptor(decoded)
		cryptfs.Clear(decoded)
		return cc, err
	}

	cc, err := cryptfs.NewAESCryptor(key)
	cryptfs.Clear(key)
	return cc, err
}

func validAESKeyLen(n int) bool {
	return n == 16 || n == 24 || n == 32
}

// readAESKey returns the AES key from a file, or pathOrValue itself when it is not a file.
//
// A key file can end with a newline. The newline is removed only when the key length
// is not 16, 24 or 32 bytes before removal and the result has one of these lengths
// or starts with "base64:". A raw binary key with a valid length is never changed,
// even if its last byte is '\n'.
func readAESKey(pathOrValue string) ([]byte, error) {
	if _, err := os.Stat(pathOrValue); err != nil {
		return []byte(pathOrValue), nil
	}
	key, err := os.ReadFile(pathOrValue)
	if err != nil {
		return nil, fmt.Errorf("opening %s failed: %v", pathOrValue, err)
	}
	if validAESKeyLen(len(key)) {
		return key, nil
	}
	var trimmed []byte
	switch {
	case bytes.HasSuffix(key, []byte("\r\n")):
		trimmed = key[:len(key)-2]
	case bytes.HasSuffix(key, []byte("\n")):
		trimmed = key[:len(key)-1]
	default:
		return key, nil
	}
	if validAESKeyLen(len(trimmed)) || bytes.HasPrefix(trimmed, []byte(base64EncodedPrefix)) {
		return trimmed, nil
	}
	return key, nil
}

func openGPGCryptor(publicKeyPath, privateKeyPath, passwordFile string) (cryptfs.Cryptor, error) {
	if passwordFile != "" && privateKeyPath == "" {
		return nil, errors.New("-gpg-password-file requires -gpg-private-key")
	}

	var password []byte
	if passwordFile != "" {
		var err error
		password, err = readPassword(passwordFile)
		if err != nil {
			return nil, fmt.Errorf("GPG password: %w", err)
		}
		defer cryptfs.Clear(password)
	}

	switch {
	case publicKeyPath != "" && privateKeyPath != "":
		return cryptfs.NewGPGCryptorFile(publicKeyPath, privateKeyPath, password)
	case publicKeyPath != "":
		return cryptfs.NewGPGEncryptorFile(publicKeyPath)
	default:
		return cryptfs.NewGPGDecryptorFile(privateKeyPath, password)
	}
}

func readPassword(path string) ([]byte, error) {
	var bs []byte
	var err error
	if path == "-" {
		bs, err = io.ReadAll(os.Stdin)
	} else {
		bs, err = os.ReadFile(path)
	}
	if err != nil {
		return nil, err
	}
	return bytes.TrimRight(bs, "\r\n"), nil
}

func decrypt(cc *cryptfs.FS, path string) ([]byte, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("opening %s -- %v", path, err)
	}
	return cc.Reveal(raw)
}

func encrypt(cc *cryptfs.FS, path string) ([]byte, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("opening %s -- %v", path, err)
	}
	return cc.Disfigure(raw)
}
