## cryptfs

`cryptfs` offers a command line utility for encrypting / decrypting files.

The command line tool supports AES and GPG encryption and Base64 encoding only. It does not support Vault, gzip compression, HMAC or the streaming (CRFS) format.

### Install

```
go install github.com/moov-io/cryptfs/cmd/cryptfs@latest
```

### Usage

```
$ cryptfs -help
Usage of cryptfs:
  -aes string
    	Configure AES encryption with the specified key. Can also be a filepath.
    	Prefix value with 'base64:' to decode key.
    	Prefer a key file. A key given on the command line is visible in the process list.
  -base64
    	Configure Base64 encoding
  -decrypt string
    	Filepath to load and attempt decryption
  -encrypt string
    	Filepath to load and attempt encryption
  -gpg-key string
    	Key ID, fingerprint, or user ID substring to select from the GPG keyring
  -gpg-keyring string
    	Filepath of a GPG keyring file or home directory (defaults to GNUPGHOME or ~/.gnupg when -gpg-key is set)
  -gpg-password-file string
    	Filepath of the GPG private key password. Use '-' to read it from stdin.
  -gpg-private-key string
    	Filepath of an ASCII-armored GPG private key used to decrypt
  -gpg-public-key string
    	Filepath of an ASCII-armored GPG public key used to encrypt
  -output string
    	Optional filepath to write final contents into
  -verbose
    	Enable verbose logging
```

The AES key must be 16, 24 or 32 bytes (AES-128, AES-192 or AES-256). Instead of `-aes`, you can set the key in the `AES_KEY` environment variable:

```
$ export AES_KEY=base64:$(openssl rand -base64 32)
$ cryptfs -encrypt coder.go -base64 -output foo.enc
```

Prefer a key file or the `AES_KEY` environment variable. Do not put the key directly after `-aes` on the command line. Other users on the same machine can see command line arguments in the process list.

A key file can end with a newline. The newline is removed only when the key does not have a valid length and the remaining bytes have a valid length (16, 24 or 32 bytes) or start with `base64:`. A raw binary key with a valid length is not changed, even if its last byte is a newline byte.

`-output` creates the output file with mode `0600`, so only the owner can read it. If the output file exists, its mode is changed to `0600`. If the mode cannot be changed, the command stops with an error.

#### Encryption

```
$ cryptfs -encrypt coder.go -verbose -aes aes.key -base64 -output foo.enc
2022/03/09 14:37:09 DEBUG Preparing foo.enc for output
```

#### Decryption

```
$ cryptfs -decrypt foo.enc -verbose -aes aes.key -base64
... (output)
```

#### GPG

Use `-gpg-public-key` to encrypt and `-gpg-private-key` to decrypt. Keys must be ASCII-armored (`gpg --armor --export` / `--export-secret-keys`). If the private key has a password, put it in a file and pass `-gpg-password-file`, or use `-gpg-password-file -` to read it from stdin. A trailing newline is ignored.

```
$ cryptfs -encrypt coder.go -gpg-public-key public.asc -output foo.enc
$ cryptfs -decrypt foo.enc -gpg-private-key private.asc -gpg-password-file password.txt
... (output)
```

When both keys are given the data is signed on encryption and the signature is verified on decryption. If you decrypt such a file with only `-gpg-private-key`, the command succeeds. But it writes the inner signed message, not the plaintext. The inner message starts with `-----BEGIN PGP SIGNATURE-----`. Give both `-gpg-public-key` and `-gpg-private-key` to verify the signature and get the plaintext.

To read keys from a local GPG keyring instead of separate key files, pass `-gpg-keyring` (a keyring file or GnuPG home directory) and/or `-gpg-key` (key ID, fingerprint, or user ID substring). When only `-gpg-key` is set, the keyring defaults to `$GNUPGHOME` or `~/.gnupg`. Legacy `pubring.gpg`/`secring.gpg` and armored keyring files are read directly; for modern keybox (`pubring.kbx`) directories, `cryptfs` falls back to exporting via the `gpg` binary if it is installed.

```
$ cryptfs -encrypt coder.go -gpg-key alice@example.com -output foo.enc
$ cryptfs -decrypt foo.enc -gpg-keyring ~/.gnupg -gpg-key alice@example.com -gpg-password-file password.txt
```

`-gpg-*` flags cannot be combined with `-aes` (or the `AES_KEY` environment variable), and `-gpg-keyring`/`-gpg-key` cannot be combined with `-gpg-public-key`/`-gpg-private-key`. See the [library README](../../README.md) for the GPG wire format and its compatibility limits with the `gpg` tool.

## Getting help

 channel | info
 ------- | -------
Twitter [@moov](https://twitter.com/moov) | You can follow Moov.io's Twitter feed to get updates on our project(s). You can also tweet us questions or just share blogs or stories.
[GitHub Issue](https://github.com/moov-io/cryptfs/issues/new) | If you are able to reproduce a problem please open a GitHub Issue under the specific project that caused the error.
[moov-io slack](https://slack.moov.io/) | Join our slack channel (`#infra`) to have an interactive discussion about the development of the project.

## Contributing

Yes please! Please review our [Contributing guide](https://github.com/moov-io/.github/blob/master/.github/CONTRIBUTING.md) and [Code of Conduct](https://github.com/moov-io/.github/blob/master/.github/CODE_OF_CONDUCT.md) to get started! Checkout our [issues for first time contributors](https://github.com/moov-io/cryptfs/contribute) for something to help out with.

This project uses [Go Modules](https://go.dev/blog/using-go-modules) and Go v1.26 or newer. See [Golang's install instructions](https://golang.org/doc/install) for help setting up Go. You can download the source code and we offer [tagged and released versions](https://github.com/moov-io/cryptfs/releases/latest) as well. We highly recommend you use a tagged release for production.

## License

Apache License 2.0 - See [LICENSE](../../LICENSE) for details.
