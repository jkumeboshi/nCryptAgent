package ppk

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"math/big"
	"strings"
	"testing"

	"golang.org/x/crypto/argon2"
)

// The files are written here following the PuTTY format description (puttygen itself is not
// available in the test environment), then read back by Parse.
func mp(b *big.Int) []byte {
	v := b.Bytes()
	if len(v) > 0 && v[0]&0x80 != 0 {
		v = append([]byte{0}, v...)
	}
	return str(v)
}

func write(version int, alg string, pub, priv []byte, pass string) []byte {
	enc := "none"
	if pass != "" {
		enc = "aes256-cbc"
	}
	comment := "test key"
	plain := append([]byte{}, priv...)
	for len(plain)%16 != 0 {
		plain = append(plain, 0xAB)
	}
	var macKey []byte
	body := plain
	extra := ""
	if version == 2 {
		h := sha1.New()
		h.Write([]byte("putty-private-key-file-mac-key"))
		if pass != "" {
			h.Write([]byte(pass))
			var k []byte
			for i := 0; i < 2; i++ {
				x := sha1.New()
				x.Write([]byte{0, 0, 0, byte(i)})
				x.Write([]byte(pass))
				k = x.Sum(k)
			}
			blk, _ := aes.NewCipher(k[:32])
			body = make([]byte, len(plain))
			cipher.NewCBCEncrypter(blk, make([]byte, 16)).CryptBlocks(body, plain)
		}
		macKey = h.Sum(nil)
	} else if pass != "" {
		salt := []byte("0123456789abcdef")
		d := argon2.IDKey([]byte(pass), salt, 8, 8192, 1, 80)
		blk, _ := aes.NewCipher(d[:32])
		body = make([]byte, len(plain))
		cipher.NewCBCEncrypter(blk, d[32:48]).CryptBlocks(body, plain)
		macKey = d[48:80]
		extra = fmt.Sprintf("Key-Derivation: Argon2id\nArgon2-Memory: 8192\nArgon2-Passes: 8\nArgon2-Parallelism: 1\nArgon2-Salt: %s\n", hex.EncodeToString(salt))
	}
	var signed []byte
	for _, p := range [][]byte{[]byte(alg), []byte(enc), []byte(comment), pub, body} {
		_ = p
	}
	signed = append(signed, str([]byte(alg))...)
	signed = append(signed, str([]byte(enc))...)
	signed = append(signed, str([]byte(comment))...)
	signed = append(signed, str(pub)...)
	signed = append(signed, str(plain)...)
	var mac []byte
	if version == 2 {
		m := hmac.New(sha1.New, macKey)
		m.Write(signed)
		mac = m.Sum(nil)
	} else {
		m := hmac.New(sha256.New, macKey)
		m.Write(signed)
		mac = m.Sum(nil)
	}
	wrap := func(b []byte) (string, int) {
		s := base64.StdEncoding.EncodeToString(b)
		var lines []string
		for len(s) > 64 {
			lines = append(lines, s[:64])
			s = s[64:]
		}
		lines = append(lines, s)
		return strings.Join(lines, "\n"), len(lines)
	}
	pb, pn := wrap(pub)
	vb, vn := wrap(body)
	return []byte(fmt.Sprintf("PuTTY-User-Key-File-%d: %s\nEncryption: %s\nComment: %s\n%sPublic-Lines: %d\n%s\nPrivate-Lines: %d\n%s\nPrivate-MAC: %s\n",
		version, alg, enc, comment, extra, pn, pb, vn, vb, hex.EncodeToString(mac)))
}

func TestParse(t *testing.T) {
	rk, _ := rsa.GenerateKey(rand.Reader, 2048)
	rk.Precompute()
	rsaPub := append(str([]byte("ssh-rsa")), append(mp(big.NewInt(int64(rk.E))), mp(rk.N)...)...)
	rsaPriv := append(mp(rk.D), append(mp(rk.Primes[0]), append(mp(rk.Primes[1]), mp(rk.Precomputed.Qinv)...)...)...)

	ek, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	point := elliptic.Marshal(elliptic.P384(), ek.X, ek.Y)
	ecPub := append(str([]byte("ecdsa-sha2-nistp384")), append(str([]byte("nistp384")), str(point)...)...)
	ecPriv := mp(ek.D)

	for _, v := range []int{2, 3} {
		for _, pass := range []string{"", "secret"} {
			name := fmt.Sprintf("v%d pass=%q", v, pass)
			k, err := Parse(write(v, "ssh-rsa", rsaPub, rsaPriv, pass), pass)
			if err != nil {
				t.Fatalf("rsa %s: %v", name, err)
			}
			if got := k.Private.(*rsa.PrivateKey); got.D.Cmp(rk.D) != 0 || got.N.Cmp(rk.N) != 0 {
				t.Fatalf("rsa %s: wrong key", name)
			}
			k, err = Parse(write(v, "ecdsa-sha2-nistp384", ecPub, ecPriv, pass), pass)
			if err != nil {
				t.Fatalf("ecdsa %s: %v", name, err)
			}
			if k.Private.(*ecdsa.PrivateKey).D.Cmp(ek.D) != 0 {
				t.Fatalf("ecdsa %s: wrong key", name)
			}
			if pass != "" {
				if _, err := Parse(write(v, "ssh-rsa", rsaPub, rsaPriv, pass), "wrong"); err != ErrPassphrase {
					t.Fatalf("%s: wrong passphrase gave %v", name, err)
				}
				if _, err := Parse(write(v, "ssh-rsa", rsaPub, rsaPriv, pass), ""); err != ErrPassphrase {
					t.Fatalf("%s: missing passphrase gave %v", name, err)
				}
			}
		}
	}
	if _, err := Parse(write(3, "ssh-ed25519", append(str([]byte("ssh-ed25519")), str(make([]byte, 32))...), str(make([]byte, 32)), ""), ""); err == nil || !strings.Contains(err.Error(), "not supported") {
		t.Fatalf("ed25519 should be reported as unsupported, got %v", err)
	}
	if _, err := Parse([]byte("hello"), ""); err == nil {
		t.Fatal("garbage accepted")
	}
	bad := write(3, "ssh-rsa", rsaPub, rsaPriv, "")
	bad[len(bad)-10] ^= 1
	if _, err := Parse(bad, ""); err == nil {
		t.Fatal("corrupted MAC accepted")
	}
}
