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
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"
)

func TestFromConfig(t *testing.T) {
	t.Run("zero value", func(t *testing.T) {
		fsys, err := FromConfig(Config{})
		require.ErrorIs(t, err, ErrNoEncryptionMethod)
		require.Nil(t, fsys)
	})

	t.Run("none", func(t *testing.T) {
		conf := Config{Encryption: EncryptionConfig{None: true}}

		fsys, err := FromConfig(conf)
		require.NoError(t, err)
		require.Equal(t, "*cryptfs.nothingCryptor", fmt.Sprintf("%T", fsys.cryptor))

		testCryptFS(t, fsys)
	})

	t.Run("gzip + base64", func(t *testing.T) {
		conf := Config{
			Encryption:  EncryptionConfig{None: true},
			Compression: CompressionConfig{Gzip: &GzipConfig{}},
			Encoding:    EncodingConfig{Base64: true},
		}

		fsys, err := FromConfig(conf)
		require.NoError(t, err)
		require.Equal(t, "*cryptfs.nothingCryptor", fmt.Sprintf("%T", fsys.cryptor))

		testCryptFS(t, fsys)
	})

	t.Run("AES", func(t *testing.T) {
		conf := Config{
			Encryption: EncryptionConfig{
				AES: &AESConfig{Key: strings.Repeat("1", 16)},
			},
		}

		fsys, err := FromConfig(conf)
		require.NoError(t, err)
		require.Equal(t, "*cryptfs.AESCryptor", fmt.Sprintf("%T", fsys.cryptor))

		testCryptFS(t, fsys)
	})

	t.Run("AES - filepath error", func(t *testing.T) {
		conf := Config{
			Encryption: EncryptionConfig{
				AES: &AESConfig{KeyPath: "/does/not/exist"},
			},
		}

		fsys, err := FromConfig(conf)
		require.Error(t, err)
		require.Nil(t, fsys)
	})

	t.Run("GPG one-sided", func(t *testing.T) {
		enc := Config{
			Encryption: EncryptionConfig{
				GPG: &GPGConfig{PublicPath: filepath.Join("internal", "gpgx", "testdata", "key.pub")},
			},
		}

		fsys, err := FromConfig(enc)
		require.NoError(t, err)

		parent := t.TempDir()
		path := filepath.Join(parent, "foo.txt")
		err = fsys.WriteFile(path, []byte("hello, world"), 0600)
		require.NoError(t, err)

		dec := Config{
			Encryption: EncryptionConfig{
				GPG: &GPGConfig{
					PrivatePath:     filepath.Join("internal", "gpgx", "testdata", "key.priv"),
					PrivatePassword: "password",
				},
			},
		}

		fsys, err = FromConfig(dec)
		require.NoError(t, err)
		require.Equal(t, "*cryptfs.GPGCryptor", fmt.Sprintf("%T", fsys.cryptor))

		bs, err := fsys.ReadFile(path)
		require.NoError(t, err)
		require.Equal(t, "hello, world", string(bs))
	})

	t.Run("GPG both filepaths", func(t *testing.T) {
		conf := Config{
			Encryption: EncryptionConfig{
				GPG: &GPGConfig{
					PublicPath:      filepath.Join("internal", "gpgx", "testdata", "key.pub"),
					PrivatePath:     filepath.Join("internal", "gpgx", "testdata", "key.priv"),
					PrivatePassword: "password",
				},
			},
		}

		fsys, err := FromConfig(conf)
		require.NoError(t, err)
		require.Equal(t, "*cryptfs.GPGCryptor", fmt.Sprintf("%T", fsys.cryptor))

		testCryptFS(t, fsys)
	})

	t.Run("Vault", func(t *testing.T) {
		shouldSkipDockerTest(t)

		conf := Config{
			Encryption: EncryptionConfig{
				Vault: &VaultConfig{
					Address: "http://localhost:8200",
					Token: &TokenConfig{
						Token: "myroot",
					},
					KeyName: "testkey",
				},
			},
		}

		fsys, err := FromConfig(conf)
		require.NoError(t, err)
		require.Equal(t, "*cryptfs.VaultCryptor", fmt.Sprintf("%T", fsys.cryptor))

		testCryptFS(t, fsys)
	})
}

func TestFromFile(t *testing.T) {
	t.Run("valid", func(t *testing.T) {
		fsys, err := FromFile(filepath.Join("testdata", "valid.yaml"))
		require.NoError(t, err)
		require.NotNil(t, fsys)
		require.Equal(t, "*cryptfs.AESCryptor", fmt.Sprintf("%T", fsys.cryptor))
		require.Equal(t, "de57e09f-e299-4de6-94ab-cd89d894c900", string(fsys.hmacKey))

		fsys, err = FromFile(filepath.Join("testdata", "valid.json"))
		require.NoError(t, err)
		require.NotNil(t, fsys)
		require.Equal(t, "*cryptfs.GPGCryptor", fmt.Sprintf("%T", fsys.cryptor))
		require.Equal(t, "de57e09f-e299-4de6-94ab-cd89d894c900", string(fsys.hmacKey))
	})
}

func TestFromConfig_EncryptionMethodSelection(t *testing.T) {
	aes := &AESConfig{Key: strings.Repeat("1", 16)}
	gpg := &GPGConfig{PublicPath: filepath.Join("internal", "gpgx", "testdata", "key.pub")}

	t.Run("no method", func(t *testing.T) {
		fsys, err := FromConfig(Config{})
		require.ErrorIs(t, err, ErrNoEncryptionMethod)
		require.Nil(t, fsys)
	})

	t.Run("none", func(t *testing.T) {
		fsys, err := FromConfig(Config{Encryption: EncryptionConfig{None: true}})
		require.NoError(t, err)
		require.Equal(t, "*cryptfs.nothingCryptor", fmt.Sprintf("%T", fsys.cryptor))
	})

	t.Run("aes and gpg", func(t *testing.T) {
		fsys, err := FromConfig(Config{Encryption: EncryptionConfig{AES: aes, GPG: gpg}})
		require.ErrorIs(t, err, ErrMultipleEncryptionMethods)
		require.Nil(t, fsys)
	})

	t.Run("none and aes", func(t *testing.T) {
		fsys, err := FromConfig(Config{Encryption: EncryptionConfig{None: true, AES: aes}})
		require.ErrorIs(t, err, ErrMultipleEncryptionMethods)
		require.Nil(t, fsys)
	})

	t.Run("gpg without paths", func(t *testing.T) {
		fsys, err := FromConfig(Config{Encryption: EncryptionConfig{GPG: &GPGConfig{}}})
		require.ErrorContains(t, err, "gpg: set publicPath, privatePath, or both")
		require.Nil(t, fsys)
	})
}

func TestFromConfig_AESKey(t *testing.T) {
	key := strings.Repeat("1", 16)

	writeKey := func(t *testing.T, content []byte) string {
		path := filepath.Join(t.TempDir(), "aes.key")
		require.NoError(t, os.WriteFile(path, content, 0600))
		return path
	}

	roundTrip := func(t *testing.T, conf Config) {
		fsys, err := FromConfig(conf)
		require.NoError(t, err)
		require.Equal(t, "*cryptfs.AESCryptor", fmt.Sprintf("%T", fsys.cryptor))

		sealed, err := fsys.Disfigure([]byte("hello, world"))
		require.NoError(t, err)
		opened, err := fsys.Reveal(sealed)
		require.NoError(t, err)
		require.Equal(t, "hello, world", string(opened))
	}

	t.Run("keyPath with trailing newline", func(t *testing.T) {
		roundTrip(t, Config{Encryption: EncryptionConfig{AES: &AESConfig{KeyPath: writeKey(t, []byte(key+"\n"))}}})
		roundTrip(t, Config{Encryption: EncryptionConfig{AES: &AESConfig{KeyPath: writeKey(t, []byte(key+"\r\n"))}}})
	})

	t.Run("keyPath lone CR is not a newline", func(t *testing.T) {
		fsys, err := FromConfig(Config{Encryption: EncryptionConfig{AES: &AESConfig{KeyPath: writeKey(t, []byte(key+"\r"))}}})
		require.ErrorContains(t, err, "invalid key size 17")
		require.Nil(t, fsys)
	})

	t.Run("keyPath binary key ending in newline byte", func(t *testing.T) {
		binaryKey := append([]byte(strings.Repeat("k", 15)), '\n')
		path := writeKey(t, binaryKey)

		fsys, err := FromConfig(Config{Encryption: EncryptionConfig{AES: &AESConfig{KeyPath: path}}})
		require.NoError(t, err)

		// The same key, with the newline kept, must decrypt what this FS encrypted.
		same, err := FromCryptor(NewAESCryptor(binaryKey))
		require.NoError(t, err)
		sealed, err := fsys.Disfigure([]byte("hello, world"))
		require.NoError(t, err)
		opened, err := same.Reveal(sealed)
		require.NoError(t, err)
		require.Equal(t, "hello, world", string(opened))
	})

	t.Run("base64 prefix in key", func(t *testing.T) {
		encoded := base64.StdEncoding.EncodeToString([]byte(key))
		roundTrip(t, Config{Encryption: EncryptionConfig{AES: &AESConfig{Key: "base64:" + encoded}}})
	})

	t.Run("base64 prefix in keyPath with trailing newline", func(t *testing.T) {
		encoded := base64.StdEncoding.EncodeToString([]byte(key))
		roundTrip(t, Config{Encryption: EncryptionConfig{AES: &AESConfig{KeyPath: writeKey(t, []byte("base64:"+encoded+"\n"))}}})
	})

	t.Run("invalid base64", func(t *testing.T) {
		fsys, err := FromConfig(Config{Encryption: EncryptionConfig{AES: &AESConfig{Key: "base64:not base64!"}}})
		require.ErrorContains(t, err, "decoding base64 AES key")
		require.Nil(t, fsys)
	})
}

func TestParseConfig_RejectsUnknownFields(t *testing.T) {
	cases := map[string]string{
		"misspelled method":   "encryption:\n  aess:\n    key: \"1234567887654321\"\n",
		"misspelled hmacKey":  "hmac_key: \"secret\"\nencryption:\n  none: true\n",
		"misspelled keyPath":  "encryption:\n  aes:\n    keypath: \"/tmp/key\"\n",
		"misspelled gpg path": "encryption:\n  gpg:\n    pubPath: \"public.asc\"\n",
		"json misspelled":     `{"encryption":{"aess":{"key":"1234567887654321"}}}`,
	}
	for name, input := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := ParseConfig([]byte(input))
			require.Error(t, err)
		})
	}
}

func TestConfig_UnmarshalRejectsUnknownFields(t *testing.T) {
	t.Run("yaml", func(t *testing.T) {
		var conf Config
		err := yaml.Unmarshal([]byte("encryption:\n  aess:\n    key: \"1234567887654321\"\n"), &conf)
		require.ErrorContains(t, err, "unknown field")

		err = yaml.Unmarshal([]byte("hmac_key: \"secret\"\n"), &conf)
		require.ErrorContains(t, err, "unknown field")
	})

	t.Run("json", func(t *testing.T) {
		var conf Config
		err := json.Unmarshal([]byte(`{"encryption":{"aess":{}}}`), &conf)
		require.ErrorContains(t, err, "unknown field")

		err = json.Unmarshal([]byte(`{"encryption":{"vault":{"key_name":"x"}}}`), &conf)
		require.ErrorContains(t, err, "unknown field")
	})

	t.Run("valid", func(t *testing.T) {
		var conf Config
		require.NoError(t, yaml.Unmarshal([]byte("encryption:\n  none: true\nencoding:\n  base64: true\nhmacKey: \"secret\"\n"), &conf))
		require.True(t, conf.Encryption.None)
		require.True(t, conf.Encoding.Base64)
		require.Equal(t, "secret", conf.HMACKey)

		fsys, err := FromFile(filepath.Join("testdata", "valid.yaml"))
		require.NoError(t, err)
		require.Equal(t, "*cryptfs.AESCryptor", fmt.Sprintf("%T", fsys.cryptor))
	})
}

func TestFromFile_Errors(t *testing.T) {
	_, err := FromFile(filepath.Join("testdata", "does-not-exist.yaml"))
	require.ErrorContains(t, err, "reading")

	path := filepath.Join(t.TempDir(), "typo.yaml")
	require.NoError(t, os.WriteFile(path, []byte("encryption:\n  aess:\n    key: x\n"), 0600))
	_, err = FromFile(path)
	require.ErrorContains(t, err, "unknown field")
}

func TestConfig_UnmarshalYAMLMergeKeys(t *testing.T) {
	type wrapper struct {
		Defaults map[string]any `yaml:"defaults"`
		Security Config         `yaml:"security"`
	}

	t.Run("merge with unknown field", func(t *testing.T) {
		var w wrapper
		err := yaml.Unmarshal([]byte("defaults: &d\n  hmac_key: x\nsecurity:\n  <<: *d\n  encryption:\n    none: true\n"), &w)
		require.ErrorContains(t, err, "unknown field")
	})

	t.Run("merge with known fields", func(t *testing.T) {
		var w wrapper
		err := yaml.Unmarshal([]byte("defaults: &d\n  hmacKey: x\nsecurity:\n  <<: *d\n  encryption:\n    none: true\n"), &w)
		require.NoError(t, err)
		require.Equal(t, "x", w.Security.HMACKey)
		require.True(t, w.Security.Encryption.None)
	})

	t.Run("inline merge with unknown field", func(t *testing.T) {
		var conf Config
		err := yaml.Unmarshal([]byte("encryption:\n  <<: {aess: {key: x}}\n"), &conf)
		require.ErrorContains(t, err, "unknown field")
	})

	t.Run("null values", func(t *testing.T) {
		var conf Config
		require.NoError(t, yaml.Unmarshal([]byte("encryption: ~\n"), &conf))
		_, err := FromConfig(conf)
		require.ErrorIs(t, err, ErrNoEncryptionMethod)

		conf = Config{}
		require.NoError(t, json.Unmarshal([]byte(`{"encryption":{"aes":null}}`), &conf))
		_, err = FromConfig(conf)
		require.ErrorIs(t, err, ErrNoEncryptionMethod)
	})
}

func TestConfig_AnonymousEmbedRejectsParentFields(t *testing.T) {
	type appConfig struct {
		Config `yaml:",inline"`
		DB     string `yaml:"db"`
	}

	var conf appConfig
	err := yaml.Unmarshal([]byte("encryption:\n  none: true\ndb: postgres\n"), &conf)
	require.ErrorContains(t, err, "unknown field")
}

func TestConfig_UnmarshalYAMLCyclicMerge(t *testing.T) {
	type wrapper struct {
		Security Config `yaml:"security"`
	}

	for _, input := range []string{
		"security: &a\n  <<: *a\n  encryption:\n    none: true\n",
		"security: &a\n  <<: [*a]\n  encryption:\n    none: true\n",
	} {
		var w wrapper
		// A cyclic merge must return an error and must not overflow the stack.
		err := yaml.Unmarshal([]byte(input), &w)
		require.Error(t, err)
	}

	for _, input := range []string{
		"encryption: &a\n  <<: *a\n  none: true\n",
		"encryption: &a\n  <<: [*a]\n  none: true\n",
	} {
		_, err := ParseConfig([]byte(input))
		require.Error(t, err)
		require.NotContains(t, err.Error(), "unknown field")
	}
}
