package main

import (
	"bytes"
	"crypto/rand"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"syscall"

	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/term"
)

const (
	fileExt      = ".fox"
	saltLen      = 16
	keyLen       = 32
	formatVer    = 0x01
	argonTime    = 3
	argonMemory  = 256 * 1024
	argonThreads = 4
)

var (
	// version is set via ldflags in GitHub Actions, but 1.0.2 is the fallback
	version = "1.0.2"

	ErrInvalidFile   = errors.New("invalid or corrupted file")
	ErrWrongPassword = errors.New("decryption failed: wrong password or corrupted file")
	ErrShortFile     = errors.New("file too short")
	ErrInvalidArgs   = errors.New("invalid arguments")
)

const (
	ExitSuccess = 0
	ExitGeneral = 1
	ExitUsage   = 2
	ExitDecrypt = 3
)

// The KDF cost is part of the file format and never changes between releases. It is a variable
// only so that tests can lower it; nothing else assigns to it.
var kdf = struct {
	time, memory uint32
	threads      uint8
}{argonTime, argonMemory, argonThreads}

// Replaceable in tests.
var (
	readPassword           = readPasswordFromTerminal
	readFile               = os.ReadFile
	deliver                = writeOutput
	stdin        io.Reader = os.Stdin
	stdout                 = os.Stdout
	stderr       io.Writer = os.Stderr
)

func zero(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

// shred overwrites the file with random data before deleting it
func shred(filename string) error {
	// Lstat, not Stat: overwriting through a symlink would destroy the link's target and leave
	// it behind, while only the link itself was removed.
	info, err := os.Lstat(filename)
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("refusing to burn %s: not a regular file", filename)
	}

	f, err := os.OpenFile(filename, os.O_WRONLY, 0)
	if err != nil {
		return err
	}
	defer f.Close()

	size := info.Size()
	buff := make([]byte, 4096)
	for pass := 0; pass < 3; pass++ {
		if _, err := f.Seek(0, io.SeekStart); err != nil {
			return err
		}
		// Overwrite exactly the file's length: whole 4096-byte blocks would extend it.
		for written := int64(0); written < size; {
			n := int64(len(buff))
			if remaining := size - written; remaining < n {
				n = remaining
			}
			if _, err := io.ReadFull(rand.Reader, buff[:n]); err != nil {
				return err
			}
			if _, err := f.Write(buff[:n]); err != nil {
				return err
			}
			written += n
		}
		f.Sync()
	}
	f.Close()
	return os.Remove(filename)
}

func deriveKey(password []byte, salt []byte) []byte {
	defer zero(password)
	return argon2.IDKey(password, salt, kdf.time, kdf.memory, kdf.threads, keyLen)
}

func readPasswordFromTerminal(prompt string) ([]byte, error) {
	fd := int(syscall.Stdin)
	if !term.IsTerminal(fd) {
		return nil, fmt.Errorf("failed to read password: passwords are read from a terminal and stdin is not one")
	}
	fmt.Fprint(stderr, prompt)
	pass, err := term.ReadPassword(fd)
	fmt.Fprintln(stderr)
	if err != nil {
		return nil, fmt.Errorf("failed to read password: %w", err)
	}
	if len(pass) == 0 {
		return nil, errors.New("password cannot be empty")
	}
	return pass, nil
}

// writeOutput writes the decrypted data and reports every way that can fail. When stdout is a
// regular file it is also flushed to disk, because a full disk often only shows up at that point.
func writeOutput(w *os.File, data []byte) error {
	if _, err := w.Write(data); err != nil {
		return err
	}
	if info, err := w.Stat(); err == nil && info.Mode().IsRegular() {
		return w.Sync()
	}
	return nil
}

func encrypt(filename string) error {
	data, err := readFile(filename)
	if err != nil {
		return fmt.Errorf("read source failed: %w", err)
	}
	defer zero(data)

	outName := filename + fileExt
	// Early, friendly check (Lstat also sees dangling symlinks). The real guarantee is O_EXCL below.
	if _, err := os.Lstat(outName); err == nil {
		return fmt.Errorf("output file %s already exists", outName)
	}

	password, err := readPassword("Set password: ")
	if err != nil {
		return err
	}
	confirm, err := readPassword("Confirm password: ")
	if err != nil {
		zero(password)
		return err
	}
	match := bytes.Equal(password, confirm)
	zero(confirm)
	if !match {
		zero(password)
		return errors.New("passwords do not match")
	}

	salt := make([]byte, saltLen)
	if _, err := io.ReadFull(rand.Reader, salt); err != nil {
		zero(password)
		return fmt.Errorf("salt generation failed: %w", err)
	}

	key := deriveKey(password, salt)
	defer zero(key)

	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		return fmt.Errorf("cipher init failed: %w", err)
	}

	nonce := make([]byte, aead.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return fmt.Errorf("nonce generation failed: %w", err)
	}

	output := make([]byte, 1+len(salt)+len(nonce))
	output[0] = formatVer
	copy(output[1:], salt)
	copy(output[1+len(salt):], nonce)

	encrypted := aead.Seal(output, nonce, data, nil)

	// O_EXCL: fail if the name exists at all, including as a symlink, so that nothing created
	// while the user was typing the password can be overwritten or followed.
	out, err := os.OpenFile(outName, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		if errors.Is(err, os.ErrExist) {
			return fmt.Errorf("output file %s already exists", outName)
		}
		return fmt.Errorf("write failed: %w", err)
	}
	_, err = out.Write(encrypted)
	if err == nil {
		err = out.Sync()
	}
	if cerr := out.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		os.Remove(outName) // we created it a moment ago; do not leave a truncated vault behind
		return fmt.Errorf("write failed: %w", err)
	}

	fmt.Fprintf(stderr, "✔ Encrypted: %s\n", outName)
	return nil
}

func decrypt(filename string, burn bool) error {
	if len(filename) < len(fileExt) || filename[len(filename)-len(fileExt):] != fileExt {
		return fmt.Errorf("%w: not a .fox file", ErrInvalidArgs)
	}

	if burn {
		// Decide before anything is printed: burning a link would destroy what it points at.
		info, err := os.Lstat(filename)
		if err != nil {
			return fmt.Errorf("read failed: %w", err)
		}
		if !info.Mode().IsRegular() {
			return fmt.Errorf("%w: burn needs a regular file, not a link or device", ErrInvalidArgs)
		}
	}

	raw, err := readFile(filename)
	if err != nil {
		return fmt.Errorf("read failed: %w", err)
	}

	if len(raw) < 1+saltLen+chacha20poly1305.NonceSizeX {
		return ErrShortFile
	}

	if raw[0] != formatVer {
		return fmt.Errorf("%w: unsupported version 0x%x", ErrInvalidFile, raw[0])
	}

	salt := raw[1 : 1+saltLen]
	nonce := raw[1+saltLen : 1+saltLen+chacha20poly1305.NonceSizeX]
	ciphertext := raw[1+saltLen+chacha20poly1305.NonceSizeX:]

	password, err := readPassword("Password: ")
	if err != nil {
		return err
	}

	key := deriveKey(password, salt)
	defer zero(key)

	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		return fmt.Errorf("cipher init failed: %w", err)
	}

	plaintext, err := aead.Open(nil, nonce, ciphertext, nil)
	if err != nil {
		return ErrWrongPassword
	}
	defer zero(plaintext)

	// A failed write must be an error. For burn it is also the signal NOT to destroy the only
	// encrypted copy of data that never arrived.
	if err := deliver(stdout, plaintext); err != nil {
		return fmt.Errorf("writing the decrypted data failed (the encrypted file was left untouched): %w", err)
	}

	if burn {
		fmt.Fprint(stderr, "\n🔥 Delete encrypted file after decrypt? (y/N): ")
		var confirm string
		fmt.Fscanln(stdin, &confirm)
		if confirm != "y" && confirm != "Y" {
			return errors.New("burn cancelled")
		}

		fmt.Fprintln(stderr, "🔥 Burning file...")
		return shred(filename)
	}

	return nil
}

func run(args []string) int {
	if len(args) > 0 && (args[0] == "-v" || args[0] == "--version") {
		fmt.Fprintf(stdout, "fox-vault %s\n", version)
		return ExitSuccess
	}

	fs := flag.NewFlagSet("fox", flag.ContinueOnError)
	fs.SetOutput(stderr)
	mode := fs.String("m", "", "Mode: lock, unlock, or burn")
	file := fs.String("f", "", "Target file")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return ExitSuccess
		}
		return ExitUsage
	}

	if *file == "" || *mode == "" {
		fmt.Fprintln(stderr, "Usage: fox -m [lock|unlock|burn] -f <filename>")
		return ExitUsage
	}

	var err error
	switch *mode {
	case "lock":
		err = encrypt(*file)
	case "unlock":
		err = decrypt(*file, false)
	case "burn":
		err = decrypt(*file, true)
	default:
		fmt.Fprintln(stderr, "Invalid mode. Use -m lock, unlock, or burn")
		return ExitUsage
	}

	if err != nil {
		fmt.Fprintf(stderr, "✘ Error: %v\n", err)
		switch {
		case errors.Is(err, ErrWrongPassword):
			return ExitDecrypt
		case errors.Is(err, ErrInvalidArgs):
			return ExitUsage
		default:
			return ExitGeneral
		}
	}
	return ExitSuccess
}

func main() {
	os.Exit(run(os.Args[1:]))
}
