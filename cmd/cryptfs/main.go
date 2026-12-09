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
	flagAES = flag.String("aes", os.Getenv("AES_KEY"), strings.TrimSpace(`
Configure AES encryption with the specified key. Can also be a filepath.
Prefix value with 'base64:' to decode key. Defaults to the AES_KEY environment variable.
`))

	flagGPGPublicKey    = flag.String("gpg-public-key", "", "Filepath of an ASCII-armored GPG public key used to encrypt")
	flagGPGPrivateKey   = flag.String("gpg-private-key", "", "Filepath of an ASCII-armored GPG private key used to decrypt")
	flagGPGPasswordFile = flag.String("gpg-password-file", "", "Filepath of the GPG private key password. Use '-' to read it from stdin.")
)

func main() {
	flag.Parse()

	// Determine what action to take
	var out []byte
	switch {
	case *flagDecrypt != "":
		cc, err := setupCryptfs()
		if err != nil {
			log.Fatalf("ERROR creating cryptfs: %v", err)
		}
		out, err = decrypt(cc, *flagDecrypt)
		if err != nil {
			log.Fatalf("ERROR during decryption: %v", err)
		}

	case *flagEncrypt != "":
		cc, err := setupCryptfs()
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

	fd, err := os.Create(flagValue)
	if err != nil {
		log.Fatalf("ERROR opening %s -- %v", flagValue, err)
	}
	if *flagVerbose {
		log.Printf("DEBUG Preparing %s for output", fd.Name()) // #nosec G706
	}
	return fd
}

const base64EncodedPrefix = "base64:"

func setupCryptfs() (*cryptfs.FS, error) {
	var cc cryptfs.Cryptor
	var err error

	useGPG := *flagGPGPublicKey != "" || *flagGPGPrivateKey != "" || *flagGPGPasswordFile != ""

	switch {
	case useGPG && *flagAES != "":
		return nil, errors.New("conflicting keys, use either -aes or the -gpg-* flags")
	case useGPG:
		cc, err = openGPGCryptor(*flagGPGPublicKey, *flagGPGPrivateKey, *flagGPGPasswordFile)
	case *flagAES != "":
		cc, err = openAESCryptor(*flagAES)
	default:
		return nil, errors.New("no key specified, use -aes, -gpg-public-key, -gpg-private-key or set the AES_KEY environment variable")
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
	data, err := readFile(pathOrValue)
	if err != nil {
		return nil, fmt.Errorf("AES key decode: %v", err)
	}

	// Optionally decode base64 data
	if strings.HasPrefix(data, base64EncodedPrefix) {
		data = strings.TrimPrefix(data, base64EncodedPrefix)

		key, err := base64.StdEncoding.DecodeString(data)
		if err != nil {
			return nil, fmt.Errorf("decoding AES key: %v", err)
		}
		cc, err := cryptfs.NewAESCryptor(key)
		cryptfs.Clear(key)
		return cc, err
	}

	key := []byte(data)
	cc, err := cryptfs.NewAESCryptor(key)
	cryptfs.Clear(key)
	return cc, err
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

// readFile will return the contents of pathOrValue on the local filesystem
// or return pathOrValue directly.
func readFile(pathOrValue string) (string, error) {
	if _, err := os.Stat(pathOrValue); err == nil {
		bs, err := os.ReadFile(pathOrValue)
		if err != nil {
			return "", fmt.Errorf("opening %s failed: %v", pathOrValue, err)
		}
		return string(bs), nil
	}
	return pathOrValue, nil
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
