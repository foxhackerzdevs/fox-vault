package main

import (
	"bytes"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"

	"golang.org/x/term"
)

// A vault written by the released v1.0.1 binary (password "kat-password"). If this stops
// decrypting, the file format has changed and every existing vault is at risk.
const knownAnswerVault = "01cd692115e40f21408de81c3cf79b32d6ca98effbdf26569486d0ed26f31b7726a8867da4151ddf3af8c0a02c5acac6dfc89551ff02d2923d063b6179084990c7eafb11c24bbc778bc837891fd31aaf10c2b9e757"

// ---- helpers ---------------------------------------------------------------------------

// lowCost makes the KDF cheap for tests that are not about its cost.
func lowCost(t *testing.T) {
	t.Helper()
	old := kdf
	kdf.time, kdf.memory, kdf.threads = 1, 64, 1
	t.Cleanup(func() { kdf = old })
}

// passwords answers the password prompts with the given values, in order. It returns every
// slice it handed out so a test can check they were wiped.
func passwords(t *testing.T, pws ...string) *[][]byte {
	t.Helper()
	handed := &[][]byte{}
	old := readPassword
	i := 0
	readPassword = func(string) ([]byte, error) {
		if i >= len(pws) {
			t.Fatalf("unexpected password prompt number %d", i+1)
		}
		p := []byte(pws[i])
		i++
		*handed = append(*handed, p)
		return p, nil
	}
	t.Cleanup(func() { readPassword = old })
	return handed
}

// samePassword answers any number of prompts with the same password.
func samePassword(t *testing.T, pw string) {
	t.Helper()
	old := readPassword
	readPassword = func(string) ([]byte, error) { return []byte(pw), nil }
	t.Cleanup(func() { readPassword = old })
}

// captureStdout sends the program's stdout to a regular file and returns a function that reads it.
func captureStdout(t *testing.T) func() []byte {
	t.Helper()
	f, err := os.Create(filepath.Join(t.TempDir(), "stdout"))
	if err != nil {
		t.Fatal(err)
	}
	old := stdout
	stdout = f
	t.Cleanup(func() { stdout = old; f.Close() })
	return func() []byte {
		b, err := os.ReadFile(f.Name())
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
}

func captureStderr(t *testing.T) *bytes.Buffer {
	t.Helper()
	var b bytes.Buffer
	old := stderr
	stderr = &b
	t.Cleanup(func() { stderr = old })
	return &b
}

func answers(t *testing.T, s string) {
	t.Helper()
	old := stdin
	stdin = strings.NewReader(s)
	t.Cleanup(func() { stdin = old })
}

// failingStdout makes every write to stdout fail with "no space left on device" (Linux).
func failingStdout(t *testing.T) {
	t.Helper()
	f, err := os.OpenFile("/dev/full", os.O_WRONLY, 0)
	if err != nil {
		t.Skip("/dev/full is not available on this system")
	}
	old := stdout
	stdout = f
	t.Cleanup(func() { stdout = old; f.Close() })
}

func write(t *testing.T, path string, data []byte) {
	t.Helper()
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
}

func read(t *testing.T, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// makeVault encrypts data and returns the path of the resulting .fox file.
func makeVault(t *testing.T, dir string, data []byte, pw string) string {
	t.Helper()
	captureStderr(t)
	src := filepath.Join(dir, "plain.bin")
	write(t, src, data)
	passwords(t, pw, pw)
	if err := encrypt(src); err != nil {
		t.Fatalf("encrypt: %v", err)
	}
	return src + fileExt
}

func symlinkOrSkip(t *testing.T, target, link string) {
	t.Helper()
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("cannot create symlinks here: %v", err)
	}
}

// ---- format and cryptography -----------------------------------------------------------

func TestKDFParametersAreTheDocumentedOnes(t *testing.T) {
	if argonTime != 3 || argonMemory != 256*1024 || argonThreads != 4 || keyLen != 32 || saltLen != 16 || formatVer != 1 {
		t.Fatal("the KDF cost or format constants changed: this breaks every existing vault")
	}
}

func TestKnownAnswerVaultFromTheReleasedBinary(t *testing.T) {
	raw, err := hex.DecodeString(knownAnswerVault)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "kat.fox")
	write(t, path, raw)
	passwords(t, "kat-password")
	out := captureStdout(t)
	captureStderr(t)
	if err := decrypt(path, false); err != nil { // real, full-cost Argon2id parameters
		t.Fatalf("the released format no longer decrypts: %v", err)
	}
	if got := string(out()); got != "fox-vault known answer test\n" {
		t.Fatalf("got %q", got)
	}
}

func TestRoundTripAndLayout(t *testing.T) {
	lowCost(t)
	for _, n := range []int{0, 1, 15, 16, 4095, 4096, 4097, 100000} {
		data := bytes.Repeat([]byte{0xA5, 0x01, 0xFF}, n/3+1)[:n]
		dir := t.TempDir()
		vault := makeVault(t, dir, data, "pw")
		raw := read(t, vault)
		if len(raw) != 1+saltLen+24+n+16 || raw[0] != formatVer {
			t.Fatalf("n=%d: layout is %d bytes, version %#x", n, len(raw), raw[0])
		}
		if runtime.GOOS != "windows" {
			if info, _ := os.Stat(vault); info.Mode().Perm() != 0600 {
				t.Fatalf("n=%d: permissions %v, want 0600", n, info.Mode().Perm())
			}
		}
		samePassword(t, "pw")
		out := captureStdout(t)
		if err := decrypt(vault, false); err != nil {
			t.Fatalf("n=%d: %v", n, err)
		}
		if !bytes.Equal(out(), data) {
			t.Fatalf("n=%d: round trip changed the data", n)
		}
	}
}

func TestEveryEncryptionUsesAFreshSaltAndNonce(t *testing.T) {
	lowCost(t)
	dir := t.TempDir()
	a := read(t, makeVault(t, dir, []byte("same"), "pw"))
	if err := os.Remove(filepath.Join(dir, "plain.bin"+fileExt)); err != nil {
		t.Fatal(err)
	}
	b := read(t, makeVault(t, dir, []byte("same"), "pw"))
	if bytes.Equal(a[1:17], b[1:17]) || bytes.Equal(a[17:41], b[17:41]) || bytes.Equal(a[41:], b[41:]) {
		t.Fatal("salt, nonce or ciphertext repeated between two encryptions")
	}
}

func TestEveryByteAndEveryLengthIsAuthenticated(t *testing.T) {
	lowCost(t)
	vault := makeVault(t, t.TempDir(), []byte("twenty bytes of data"), "pw")
	raw := read(t, vault)
	bad := filepath.Join(t.TempDir(), "bad.fox")
	samePassword(t, "pw")
	out := captureStdout(t)

	try := func(label string, blob []byte, want error) {
		t.Helper()
		write(t, bad, blob)
		err := decrypt(bad, false)
		if err == nil || !errors.Is(err, want) {
			t.Fatalf("%s: got %v, want %v", label, err, want)
		}
	}
	for i := range raw {
		flipped := append([]byte(nil), raw...)
		flipped[i] ^= 0x01
		if i == 0 {
			try("version byte", flipped, ErrInvalidFile)
		} else {
			try("flipped byte "+string(rune('0'+i%10)), flipped, ErrWrongPassword)
		}
	}
	for n := 0; n < len(raw); n++ {
		if n < 1+saltLen+24 {
			try("truncated", raw[:n], ErrShortFile)
		} else {
			try("truncated", raw[:n], ErrWrongPassword)
		}
	}
	try("one byte appended", append(append([]byte(nil), raw...), 0), ErrWrongPassword)
	if len(out()) != 0 {
		t.Fatal("plaintext was released for a modified vault")
	}
}

func TestWrongPasswordReleasesNothing(t *testing.T) {
	lowCost(t)
	vault := makeVault(t, t.TempDir(), []byte("secret"), "right")
	samePassword(t, "wrong")
	out := captureStdout(t)
	if err := decrypt(vault, false); !errors.Is(err, ErrWrongPassword) || len(out()) != 0 {
		t.Fatalf("err=%v, output=%q", err, out())
	}
}

func TestPasswordsAreWipedAfterUse(t *testing.T) {
	lowCost(t)
	captureStderr(t)
	dir := t.TempDir()
	src := filepath.Join(dir, "p.bin")
	write(t, src, []byte("data"))
	handed := passwords(t, "first-secret", "first-secret")
	if err := encrypt(src); err != nil {
		t.Fatal(err)
	}
	for i, p := range *handed {
		if !bytes.Equal(p, make([]byte, len(p))) {
			t.Fatalf("encrypt left password %d in memory: %q", i+1, p)
		}
	}
	handed = passwords(t, "first-secret")
	captureStdout(t)
	if err := decrypt(src+fileExt, false); err != nil {
		t.Fatal(err)
	}
	if p := (*handed)[0]; !bytes.Equal(p, make([]byte, len(p))) {
		t.Fatalf("decrypt left the password in memory: %q", p)
	}
}

func TestPasswordsMustMatch(t *testing.T) {
	lowCost(t)
	captureStderr(t)
	dir := t.TempDir()
	src := filepath.Join(dir, "m.bin")
	write(t, src, []byte("data"))
	passwords(t, "one", "two")
	err := encrypt(src)
	if err == nil || !strings.Contains(err.Error(), "do not match") {
		t.Fatalf("got %v", err)
	}
	if _, statErr := os.Lstat(src + fileExt); statErr == nil {
		t.Fatal("an output file was created despite the mismatch")
	}
}

// ---- never overwrite --------------------------------------------------------------------

func TestRefusesToOverwriteAnExistingFile(t *testing.T) {
	lowCost(t)
	captureStderr(t)
	dir := t.TempDir()
	src := filepath.Join(dir, "s.txt")
	write(t, src, []byte("data"))
	write(t, src+fileExt, []byte("KEEP ME"))
	samePassword(t, "pw")
	if err := encrypt(src); err == nil || !strings.Contains(err.Error(), "already exists") {
		t.Fatalf("got %v", err)
	}
	if string(read(t, src+fileExt)) != "KEEP ME" {
		t.Fatal("the existing file was modified")
	}
}

func TestRefusesToFollowASymlinkAtTheOutputName(t *testing.T) {
	lowCost(t)
	captureStderr(t)
	dir := t.TempDir()
	src := filepath.Join(dir, "s.txt")
	write(t, src, []byte("data"))
	victim := filepath.Join(dir, "victim.txt")
	write(t, victim, []byte("IMPORTANT"))
	symlinkOrSkip(t, victim, src+fileExt)
	samePassword(t, "pw")
	if err := encrypt(src); err == nil {
		t.Fatal("encrypt succeeded through a symlink")
	}
	if string(read(t, victim)) != "IMPORTANT" {
		t.Fatal("the symlink's target was overwritten")
	}
}

func TestADanglingSymlinkDoesNotCreateItsTarget(t *testing.T) {
	lowCost(t)
	captureStderr(t)
	dir := t.TempDir()
	src := filepath.Join(dir, "s.txt")
	write(t, src, []byte("data"))
	target := filepath.Join(dir, "created-by-the-link")
	symlinkOrSkip(t, target, src+fileExt)
	samePassword(t, "pw")
	if err := encrypt(src); err == nil {
		t.Fatal("encrypt succeeded through a dangling symlink")
	}
	if _, err := os.Lstat(target); err == nil {
		t.Fatal("the symlink's target was created")
	}
}

func TestSomethingAppearingWhileThePasswordIsTypedIsNotOverwritten(t *testing.T) {
	for _, kind := range []string{"file", "symlink"} {
		t.Run(kind, func(t *testing.T) {
			lowCost(t)
			captureStderr(t)
			dir := t.TempDir()
			src := filepath.Join(dir, "s.txt")
			write(t, src, []byte("data"))
			victim := filepath.Join(dir, "victim.txt")
			write(t, victim, []byte("IMPORTANT"))
			old := readPassword
			calls := 0
			readPassword = func(string) ([]byte, error) {
				calls++
				if calls == 1 { // the user is typing; the existence check has already passed
					if kind == "file" {
						write(t, src+fileExt, []byte("IMPORTANT"))
					} else {
						symlinkOrSkip(t, victim, src+fileExt)
					}
				}
				return []byte("pw"), nil
			}
			t.Cleanup(func() { readPassword = old })
			if err := encrypt(src); err == nil || !strings.Contains(err.Error(), "already exists") {
				t.Fatalf("got %v", err)
			}
			if string(read(t, victim)) != "IMPORTANT" {
				t.Fatal("the file planted during the prompt was overwritten")
			}
			if kind == "file" && string(read(t, src+fileExt)) != "IMPORTANT" {
				t.Fatal("the file planted during the prompt was overwritten")
			}
		})
	}
}

// ---- burn and shred ---------------------------------------------------------------------

func TestUnlockReportsAFailedWrite(t *testing.T) {
	lowCost(t)
	vault := makeVault(t, t.TempDir(), []byte("secret"), "pw")
	samePassword(t, "pw")
	failingStdout(t)
	if err := decrypt(vault, false); err == nil {
		t.Fatal("a failed write of the decrypted data was reported as success")
	}
}

func TestBurnNeverDestroysTheVaultIfTheDataWasNotDelivered(t *testing.T) {
	lowCost(t)
	vault := makeVault(t, t.TempDir(), []byte("the only copy"), "pw")
	samePassword(t, "pw")
	failingStdout(t)
	answers(t, "y\n")
	errBuf := captureStderr(t)
	if err := decrypt(vault, true); err == nil {
		t.Fatal("burn reported success although nothing was delivered")
	}
	if _, err := os.Lstat(vault); err != nil {
		t.Fatal("the only encrypted copy was destroyed")
	}
	if strings.Contains(errBuf.String(), "Delete encrypted file") {
		t.Fatal("burn offered to delete a vault whose content was never delivered")
	}
}

func TestBurnDeletesTheVaultAfterDelivery(t *testing.T) {
	lowCost(t)
	vault := makeVault(t, t.TempDir(), []byte("read me once"), "pw")
	samePassword(t, "pw")
	out := captureStdout(t)
	answers(t, "y\n")
	captureStderr(t)
	if err := decrypt(vault, true); err != nil {
		t.Fatal(err)
	}
	if string(out()) != "read me once" {
		t.Fatalf("output %q", out())
	}
	if _, err := os.Lstat(vault); err == nil {
		t.Fatal("the vault still exists")
	}
}

func TestBurnDeclined(t *testing.T) {
	for _, reply := range []string{"n\n", "\n", ""} { // "" is end of input, e.g. Ctrl-D
		lowCost(t)
		vault := makeVault(t, t.TempDir(), []byte("keep"), "pw")
		samePassword(t, "pw")
		out := captureStdout(t)
		answers(t, reply)
		captureStderr(t)
		if err := decrypt(vault, true); err == nil || !strings.Contains(err.Error(), "burn cancelled") {
			t.Fatalf("reply %q: got %v", reply, err)
		}
		if _, err := os.Lstat(vault); err != nil {
			t.Fatalf("reply %q: the vault was deleted", reply)
		}
		if string(out()) != "keep" {
			t.Fatalf("reply %q: the content should have been printed before asking", reply)
		}
	}
}

func TestBurnRefusesALinkBeforePrintingAnything(t *testing.T) {
	lowCost(t)
	dir := t.TempDir()
	vault := makeVault(t, dir, []byte("secret"), "pw")
	before := read(t, vault)
	link := filepath.Join(dir, "link.fox")
	symlinkOrSkip(t, vault, link)
	samePassword(t, "pw")
	out := captureStdout(t)
	answers(t, "y\n")
	captureStderr(t)
	err := decrypt(link, true)
	if !errors.Is(err, ErrInvalidArgs) {
		t.Fatalf("got %v", err)
	}
	if len(out()) != 0 {
		t.Fatal("plaintext was printed before the refusal")
	}
	if !bytes.Equal(read(t, vault), before) {
		t.Fatal("the link's target was modified")
	}
}

func TestShredOverwritesExactlyTheFileAndRemovesIt(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "x.fox")
	write(t, path, bytes.Repeat([]byte("A"), 5000))
	witness := filepath.Join(dir, "witness")
	if err := os.Link(path, witness); err != nil { // keeps the inode readable after the unlink
		t.Skipf("hard links are not available: %v", err)
	}
	if err := shred(path); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(path); err == nil {
		t.Fatal("the file was not removed")
	}
	left := read(t, witness)
	if len(left) != 5000 {
		t.Fatalf("the file is %d bytes after shredding, was 5000", len(left))
	}
	if n := bytes.Count(left, []byte("A")); n > 200 { // random data would hold about 20
		t.Fatalf("%d of 5000 bytes are still the original content", n)
	}
}

func TestShredRefusesAnythingButARegularFile(t *testing.T) {
	if err := shred(t.TempDir()); err == nil {
		t.Fatal("shredded a directory")
	}
}

// ---- the command line -------------------------------------------------------------------

func TestExitCodes(t *testing.T) {
	lowCost(t)
	dir := t.TempDir()
	vault := makeVault(t, dir, []byte("data"), "pw")
	plain := filepath.Join(dir, "plain.txt")
	write(t, plain, []byte("x"))

	cases := []struct {
		name string
		args []string
		pw   string
		want int
	}{
		{"version", []string{"-v"}, "", ExitSuccess},
		{"long version", []string{"--version"}, "", ExitSuccess},
		{"no arguments", nil, "", ExitUsage},
		{"mode without a file", []string{"-m", "lock"}, "", ExitUsage},
		{"unknown mode", []string{"-m", "bogus", "-f", plain}, "", ExitUsage},
		{"unknown flag", []string{"-x"}, "", ExitUsage},
		{"unlock of a name without .fox", []string{"-m", "unlock", "-f", plain}, "", ExitUsage},
		{"lock of a missing file", []string{"-m", "lock", "-f", filepath.Join(dir, "missing")}, "pw", ExitGeneral},
		{"unlock with the wrong password", []string{"-m", "unlock", "-f", vault}, "wrong", ExitDecrypt},
		{"unlock with the right password", []string{"-m", "unlock", "-f", vault}, "pw", ExitSuccess},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			captureStderr(t)
			captureStdout(t)
			samePassword(t, c.pw)
			if got := run(c.args); got != c.want {
				t.Fatalf("exit code %d, want %d", got, c.want)
			}
		})
	}
}

func TestVersionIsPrinted(t *testing.T) {
	out := captureStdout(t)
	if run([]string{"-v"}) != ExitSuccess || !strings.HasPrefix(string(out()), "fox-vault ") {
		t.Fatalf("got %q", out())
	}
}

func TestPasswordPromptExplainsAPipedStdin(t *testing.T) {
	if term.IsTerminal(int(syscall.Stdin)) {
		t.Skip("stdin is a terminal here")
	}
	_, err := readPasswordFromTerminal("Password: ")
	if err == nil || !strings.Contains(err.Error(), "terminal") {
		t.Fatalf("got %v", err)
	}
}

func TestShredDoesNotTouchWhatALinkPointsTo(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "target.dat")
	write(t, target, bytes.Repeat([]byte("T"), 100))
	link := filepath.Join(dir, "link.fox")
	symlinkOrSkip(t, target, link)
	if err := shred(link); err == nil {
		t.Fatal("shred accepted a symlink")
	}
	if !bytes.Equal(read(t, target), bytes.Repeat([]byte("T"), 100)) {
		t.Fatal("the symlink's target was overwritten")
	}
}

func TestSensitiveBuffersAreWipedAfterUse(t *testing.T) {
	lowCost(t)
	captureStderr(t)
	captureStdout(t)

	// encrypt: the plaintext read from the source file
	var source []byte
	oldRead := readFile
	readFile = func(name string) ([]byte, error) {
		b, err := oldRead(name)
		source = b
		return b, err
	}
	t.Cleanup(func() { readFile = oldRead })
	dir := t.TempDir()
	src := filepath.Join(dir, "w.bin")
	write(t, src, []byte("plaintext that must not linger in memory"))
	samePassword(t, "pw")
	if err := encrypt(src); err != nil {
		t.Fatal(err)
	}
	if len(source) == 0 || !bytes.Equal(source, make([]byte, len(source))) {
		t.Fatalf("encrypt left the plaintext in memory: %q", source)
	}
	readFile = oldRead

	// decrypt: the decrypted data, on success and when delivery fails
	for _, fail := range []bool{false, true} {
		var delivered []byte
		oldDeliver := deliver
		deliver = func(w *os.File, data []byte) error {
			delivered = data
			if fail {
				return errors.New("simulated write failure")
			}
			return nil
		}
		err := decrypt(src+fileExt, false)
		deliver = oldDeliver
		if (err != nil) != fail {
			t.Fatalf("fail=%v: got %v", fail, err)
		}
		if len(delivered) == 0 || !bytes.Equal(delivered, make([]byte, len(delivered))) {
			t.Fatalf("fail=%v: decrypt left the plaintext in memory: %q", fail, delivered)
		}
	}
}
