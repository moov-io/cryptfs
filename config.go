package cryptfs

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"

	"gopkg.in/yaml.v3"
)

type Config struct {
	Compression CompressionConfig `json:"compression" yaml:"compression"`
	Encryption  EncryptionConfig  `json:"encryption" yaml:"encryption"`
	Encoding    EncodingConfig    `json:"encoding" yaml:"encoding"`

	HMACKey string `json:"hmacKey" yaml:"hmacKey"`
}

type CompressionConfig struct {
	Gzip *GzipConfig `json:"gzip" yaml:"gzip"`
}

type GzipConfig struct {
	Level    int  `json:"level" yaml:"level"`
	Required bool `json:"required" yaml:"required"`
}

// EncryptionConfig selects the encryption method. Set exactly one of
// None, AES, GPG or Vault. None disables encryption explicitly.
type EncryptionConfig struct {
	None  bool         `json:"none" yaml:"none"`
	AES   *AESConfig   `json:"aes" yaml:"aes"`
	GPG   *GPGConfig   `json:"gpg" yaml:"gpg"`
	Vault *VaultConfig `json:"vault" yaml:"vault"`
}

// AESConfig sets the AES key directly (Key) or reads it from a file (KeyPath).
// A key that starts with "base64:" is decoded as standard base64.
// A key read from KeyPath can end with a trailing newline. The newline is
// removed only when the key length is not 16, 24 or 32 bytes before removal
// and the remaining bytes have one of these lengths or start with "base64:".
type AESConfig struct {
	Key     string `json:"key" yaml:"key"`
	KeyPath string `json:"keyPath" yaml:"keyPath"`
}

type GPGConfig struct {
	PublicPath      string `json:"publicPath" yaml:"publicPath"`
	PrivatePath     string `json:"privatePath" yaml:"privatePath"`
	PrivatePassword string `json:"privatePassword" yaml:"privatePassword"`
}

type EncodingConfig struct {
	Base64 bool `json:"base64" yaml:"base64"`
}

const base64KeyPrefix = "base64:"

func validAESKeyLen(n int) bool {
	return n == 16 || n == 24 || n == 32
}

// trimAESKeyFileNewline removes a trailing newline ("\n" or "\r\n") from a key
// read from a file, but only when the key does not have a valid AES key length
// before the removal and the result has a valid length or is base64 encoded.
// A raw binary key with a valid length is never changed, even if its last byte is '\n'.
func trimAESKeyFileNewline(key []byte) []byte {
	if validAESKeyLen(len(key)) {
		return key
	}
	var trimmed []byte
	switch {
	case bytes.HasSuffix(key, []byte("\r\n")):
		trimmed = key[:len(key)-2]
	case bytes.HasSuffix(key, []byte("\n")):
		trimmed = key[:len(key)-1]
	default:
		return key
	}
	if validAESKeyLen(len(trimmed)) || bytes.HasPrefix(trimmed, []byte(base64KeyPrefix)) {
		return trimmed
	}
	return key
}

// decodeAESKey decodes a key that starts with "base64:". Other keys are returned unchanged.
func decodeAESKey(key []byte) ([]byte, error) {
	if !bytes.HasPrefix(key, []byte(base64KeyPrefix)) {
		return key, nil
	}
	decoded, err := base64.StdEncoding.DecodeString(string(key[len(base64KeyPrefix):]))
	if err != nil {
		return nil, fmt.Errorf("decoding base64 AES key: %w", err)
	}
	return decoded, nil
}

var (
	// ErrNoEncryptionMethod is returned by FromConfig when Config does not select an encryption method.
	ErrNoEncryptionMethod = errors.New("no encryption method configured, set one of encryption.none, encryption.aes, encryption.gpg or encryption.vault")
	// ErrMultipleEncryptionMethods is returned by FromConfig when Config selects more than one encryption method.
	ErrMultipleEncryptionMethods = errors.New("multiple encryption methods configured, set only one of encryption.none, encryption.aes, encryption.gpg or encryption.vault")
)

// FromConfig will create a *FS from the given Config.
//
// FromConfig returns an error when conf does not select exactly one encryption
// method. To disable encryption, set conf.Encryption.None to true.
func FromConfig(conf Config) (*FS, error) {
	var err error

	// Encryption
	methods := 0
	for _, set := range []bool{conf.Encryption.None, conf.Encryption.AES != nil, conf.Encryption.GPG != nil, conf.Encryption.Vault != nil} {
		if set {
			methods++
		}
	}
	switch {
	case methods == 0:
		return nil, fmt.Errorf("cryptor from config: %w", ErrNoEncryptionMethod)
	case methods > 1:
		return nil, fmt.Errorf("cryptor from config: %w", ErrMultipleEncryptionMethods)
	}

	cryptor := NoEncryption()
	switch {
	case conf.Encryption.AES != nil:
		var key []byte
		if len(conf.Encryption.AES.Key) > 0 {
			key = []byte(conf.Encryption.AES.Key)
		} else {
			key, err = os.ReadFile(conf.Encryption.AES.KeyPath)
			if err != nil {
				return nil, fmt.Errorf("reading AES key from %s: %w", conf.Encryption.AES.KeyPath, err)
			}
			key = trimAESKeyFileNewline(key)
		}
		var decoded []byte
		decoded, err = decodeAESKey(key)
		if err == nil {
			cryptor, err = NewAESCryptor(decoded)
		}
		if len(decoded) > 0 && &decoded[0] != &key[0] {
			Clear(decoded)
		}
		Clear(key)

	case conf.Encryption.GPG != nil:
		gpg := conf.Encryption.GPG
		if gpg.PublicPath == "" && gpg.PrivatePath == "" {
			err = errors.New("gpg: set publicPath, privatePath, or both")
			break
		}

		password := []byte(gpg.PrivatePassword)
		switch {
		case gpg.PrivatePath == "":
			cryptor, err = NewGPGEncryptorFile(gpg.PublicPath)
		case gpg.PublicPath == "":
			cryptor, err = NewGPGDecryptorFile(gpg.PrivatePath, password)
		default:
			cryptor, err = NewGPGCryptorFile(gpg.PublicPath, gpg.PrivatePath, password)
		}
		Clear(password)

	case conf.Encryption.Vault != nil:
		cryptor, err = NewVaultCryptor(*conf.Encryption.Vault)
	}
	if err != nil {
		return nil, fmt.Errorf("cryptor from config: %w", err)
	}

	// Setup the FS
	fsys, err := New(cryptor)
	if err != nil {
		return nil, fmt.Errorf("cryptfs from config: %w", err)
	}

	// Compression
	if conf.Compression.Gzip != nil {
		compressor := Gzip()
		if conf.Compression.Gzip.Level > 0 {
			compressor = GzipLevel(conf.Compression.Gzip.Level)
		}
		if conf.Compression.Gzip.Required {
			compressor = GzipRequired(conf.Compression.Gzip.Level)
		}
		fsys.SetCompression(compressor)
	}

	// Encoding
	if conf.Encoding.Base64 {
		fsys.SetCoder(Base64())
	}

	if len(conf.HMACKey) > 0 {
		hmacKey := []byte(conf.HMACKey)
		fsys.SetHMACKey(hmacKey)
		Clear(hmacKey)
	}

	return fsys, nil
}

// ParseConfig decodes a Config from YAML or JSON data.
// Unknown fields cause an error, so a misspelled field does not silently
// disable encryption or HMAC.
func ParseConfig(data []byte) (Config, error) {
	var conf Config

	yamlDecoder := yaml.NewDecoder(bytes.NewReader(data))
	yamlDecoder.KnownFields(true)
	yamlErr := yamlDecoder.Decode(&conf)
	if yamlErr == nil {
		return conf, nil
	}

	conf = Config{}
	jsonDecoder := json.NewDecoder(bytes.NewReader(data))
	jsonDecoder.DisallowUnknownFields()
	jsonErr := jsonDecoder.Decode(&conf)
	if jsonErr == nil {
		return conf, nil
	}

	return Config{}, fmt.Errorf("error reading config\n  %w\n  %w", yamlErr, jsonErr)
}

// FromFile will read the given path and unmarshal a Config in YAML or JSON format.
// Unknown fields cause an error. If reading the config does not fail, an *FS
// will be returned from the config.
func FromFile(path string) (*FS, error) {
	bs, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("reading %s failed: %w", path, err)
	}

	conf, err := ParseConfig(bs)
	if err != nil {
		return nil, fmt.Errorf("error reading config from %s: %w", path, err)
	}
	return FromConfig(conf)
}

// UnmarshalYAML decodes a Config from YAML and rejects unknown fields.
// This makes yaml.Unmarshal fail on a misspelled field, such as "aess" or "hmac_key".
func (c *Config) UnmarshalYAML(node *yaml.Node) error {
	if err := rejectUnknownYAMLFields(node, "compression", "encryption", "encoding", "hmacKey"); err != nil {
		return err
	}
	type plain Config
	return node.Decode((*plain)(c))
}

// UnmarshalJSON decodes a Config from JSON and rejects unknown fields.
func (c *Config) UnmarshalJSON(data []byte) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	type plain Config
	return dec.Decode((*plain)(c))
}

func (c *EncryptionConfig) UnmarshalYAML(node *yaml.Node) error {
	if err := rejectUnknownYAMLFields(node, "none", "aes", "gpg", "vault"); err != nil {
		return err
	}
	type plain EncryptionConfig
	return node.Decode((*plain)(c))
}

func (c *EncryptionConfig) UnmarshalJSON(data []byte) error {
	return decodeJSONKnownFields(data, (*plainEncryptionConfig)(c))
}

type plainEncryptionConfig EncryptionConfig

func (c *CompressionConfig) UnmarshalYAML(node *yaml.Node) error {
	if err := rejectUnknownYAMLFields(node, "gzip"); err != nil {
		return err
	}
	type plain CompressionConfig
	return node.Decode((*plain)(c))
}

func (c *CompressionConfig) UnmarshalJSON(data []byte) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	type plain CompressionConfig
	return dec.Decode((*plain)(c))
}

func (c *GzipConfig) UnmarshalYAML(node *yaml.Node) error {
	if err := rejectUnknownYAMLFields(node, "level", "required"); err != nil {
		return err
	}
	type plain GzipConfig
	return node.Decode((*plain)(c))
}

func (c *GzipConfig) UnmarshalJSON(data []byte) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	type plain GzipConfig
	return dec.Decode((*plain)(c))
}

func (c *AESConfig) UnmarshalYAML(node *yaml.Node) error {
	if err := rejectUnknownYAMLFields(node, "key", "keyPath"); err != nil {
		return err
	}
	type plain AESConfig
	return node.Decode((*plain)(c))
}

func (c *AESConfig) UnmarshalJSON(data []byte) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	type plain AESConfig
	return dec.Decode((*plain)(c))
}

func (c *GPGConfig) UnmarshalYAML(node *yaml.Node) error {
	if err := rejectUnknownYAMLFields(node, "publicPath", "privatePath", "privatePassword"); err != nil {
		return err
	}
	type plain GPGConfig
	return node.Decode((*plain)(c))
}

func (c *GPGConfig) UnmarshalJSON(data []byte) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	type plain GPGConfig
	return dec.Decode((*plain)(c))
}

func (c *EncodingConfig) UnmarshalYAML(node *yaml.Node) error {
	if err := rejectUnknownYAMLFields(node, "base64"); err != nil {
		return err
	}
	type plain EncodingConfig
	return node.Decode((*plain)(c))
}

func (c *EncodingConfig) UnmarshalJSON(data []byte) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	type plain EncodingConfig
	return dec.Decode((*plain)(c))
}

func decodeJSONKnownFields(data []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	return dec.Decode(v)
}

// rejectUnknownYAMLMergeFields checks the mapping, alias, or sequence of mappings
// that a merge key ("<<") refers to.
func rejectUnknownYAMLMergeFields(node *yaml.Node, seen map[*yaml.Node]bool, allowed []string) error {
	if node.Kind == yaml.AliasNode && node.Alias != nil {
		node = node.Alias
	}
	if seen[node] {
		// A cyclic merge. Stop here and let the YAML decoder report the alias cycle.
		return nil
	}
	seen[node] = true
	if node.Kind == yaml.SequenceNode {
		for _, item := range node.Content {
			if err := rejectUnknownYAMLMergeFields(item, seen, allowed); err != nil {
				return err
			}
		}
		return nil
	}
	return rejectUnknownYAMLFieldsSeen(node, seen, allowed)
}

// rejectUnknownYAMLFields returns an error when a YAML mapping contains a key
// that is not in allowed. Non-mapping nodes are left to the normal decoder.
func rejectUnknownYAMLFields(node *yaml.Node, allowed ...string) error {
	return rejectUnknownYAMLFieldsSeen(node, map[*yaml.Node]bool{}, allowed)
}

func rejectUnknownYAMLFieldsSeen(node *yaml.Node, seen map[*yaml.Node]bool, allowed []string) error {
	if node.Kind == yaml.AliasNode && node.Alias != nil {
		node = node.Alias
	}
	if node.Kind != yaml.MappingNode {
		return nil
	}
	for i := 0; i+1 < len(node.Content); i += 2 {
		keyNode := node.Content[i]
		key := keyNode.Value
		if key == "<<" && keyNode.Tag == "!!merge" {
			if err := rejectUnknownYAMLMergeFields(node.Content[i+1], seen, allowed); err != nil {
				return err
			}
			continue
		}
		known := false
		for _, a := range allowed {
			if key == a {
				known = true
				break
			}
		}
		if !known {
			return fmt.Errorf("line %d: unknown field %q in cryptfs config", node.Content[i].Line, key)
		}
	}
	return nil
}

func (c *VaultConfig) UnmarshalYAML(node *yaml.Node) error {
	if err := rejectUnknownYAMLFields(node, "address", "token", "kubernetes", "keyName"); err != nil {
		return err
	}
	type plain VaultConfig
	return node.Decode((*plain)(c))
}

func (c *VaultConfig) UnmarshalJSON(data []byte) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	type plain VaultConfig
	return dec.Decode((*plain)(c))
}

func (c *TokenConfig) UnmarshalYAML(node *yaml.Node) error {
	if err := rejectUnknownYAMLFields(node, "token"); err != nil {
		return err
	}
	type plain TokenConfig
	return node.Decode((*plain)(c))
}

func (c *TokenConfig) UnmarshalJSON(data []byte) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	type plain TokenConfig
	return dec.Decode((*plain)(c))
}

func (c *KubernetesConfig) UnmarshalYAML(node *yaml.Node) error {
	if err := rejectUnknownYAMLFields(node, "path"); err != nil {
		return err
	}
	type plain KubernetesConfig
	return node.Decode((*plain)(c))
}

func (c *KubernetesConfig) UnmarshalJSON(data []byte) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	type plain KubernetesConfig
	return dec.Decode((*plain)(c))
}
