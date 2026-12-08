// Package ppk reads PuTTY private key files (.ppk, format 2 and 3).
// Modifications Copyright 2026.
package ppk

import (
	"bytes"
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"strconv"
	"strings"

	"golang.org/x/crypto/argon2"
)

// ErrPassphrase is returned when the file is encrypted and the passphrase is missing or wrong.
var ErrPassphrase = errors.New("wrong or missing passphrase")

// Key is a decoded PuTTY key.
type Key struct {
	Comment   string
	Algorithm string // ssh-rsa, ecdsa-sha2-nistp256, ...
	Encrypted bool
	Private   crypto.PrivateKey // *rsa.PrivateKey or *ecdsa.PrivateKey
}

// Header reads only what does not need the passphrase.
func Header(data []byte) (algorithm, comment string, encrypted bool, err error) {
	f, err := parse(data)
	if err != nil {
		return "", "", false, err
	}
	return f.algorithm, f.comment, f.encryption != "none", nil
}

type file struct {
	version               int
	algorithm, encryption string
	comment               string
	pub, priv             []byte
	mac                   []byte
	kdf                   string
	memory, passes, par   uint32
	salt                  []byte
}

func parse(data []byte) (*file, error) {
	lines := strings.Split(strings.ReplaceAll(string(data), "\r\n", "\n"), "\n")
	f := &file{}
	hdr := map[string]string{}
	var pubB64, privB64 string
	for i := 0; i < len(lines); i++ {
		l := lines[i]
		k, v, ok := strings.Cut(l, ": ")
		if !ok {
			continue
		}
		switch k {
		case "Public-Lines", "Private-Lines":
			n, err := strconv.Atoi(v)
			if err != nil || n < 0 {
				return nil, errors.New("invalid line count in file")
			}
			if i+1+n > len(lines) {
				return nil, errors.New("truncated file")
			}
			body := strings.Join(lines[i+1:i+1+n], "")
			if k == "Public-Lines" {
				pubB64 = body
			} else {
				privB64 = body
			}
			i += n
		default:
			hdr[k] = v
		}
	}
	for k, v := range hdr {
		if strings.HasPrefix(k, "PuTTY-User-Key-File-") {
			f.version, _ = strconv.Atoi(strings.TrimPrefix(k, "PuTTY-User-Key-File-"))
			f.algorithm = v
		}
	}
	if f.version != 2 && f.version != 3 {
		return nil, errors.New("not a PuTTY private key file (.ppk), or unsupported version")
	}
	f.encryption = hdr["Encryption"]
	f.comment = hdr["Comment"]
	var err error
	if f.pub, err = base64.StdEncoding.DecodeString(pubB64); err != nil {
		return nil, errors.New("invalid public key data")
	}
	if f.priv, err = base64.StdEncoding.DecodeString(privB64); err != nil {
		return nil, errors.New("invalid private key data")
	}
	if f.mac, err = hex.DecodeString(hdr["Private-MAC"]); err != nil || len(f.mac) == 0 {
		return nil, errors.New("missing or invalid Private-MAC")
	}
	if f.encryption != "none" && f.encryption != "aes256-cbc" {
		return nil, fmt.Errorf("unsupported encryption %q", f.encryption)
	}
	if f.version == 3 && f.encryption != "none" {
		f.kdf = hdr["Key-Derivation"]
		m, _ := strconv.ParseUint(hdr["Argon2-Memory"], 10, 32)
		p, _ := strconv.ParseUint(hdr["Argon2-Passes"], 10, 32)
		l, _ := strconv.ParseUint(hdr["Argon2-Parallelism"], 10, 32)
		f.memory, f.passes, f.par = uint32(m), uint32(p), uint32(l)
		if f.salt, err = hex.DecodeString(hdr["Argon2-Salt"]); err != nil || f.memory == 0 || f.passes == 0 || f.par == 0 || f.par > 255 || f.memory > 4*1024*1024 {
			return nil, errors.New("invalid key derivation parameters")
		}
	}
	return f, nil
}

func str(b []byte) []byte {
	out := make([]byte, 4, 4+len(b))
	binary.BigEndian.PutUint32(out, uint32(len(b)))
	return append(out, b...)
}

// Parse decodes and, if needed, decrypts the file. The MAC is verified, so a wrong
// passphrase is reported as ErrPassphrase.
func Parse(data []byte, passphrase string) (*Key, error) {
	f, err := parse(data)
	if err != nil {
		return nil, err
	}
	priv := f.priv
	var macKey []byte
	encrypted := f.encryption != "none"

	if encrypted && passphrase == "" {
		return nil, ErrPassphrase
	}
	if len(priv)%aes.BlockSize != 0 && encrypted {
		return nil, errors.New("invalid private key data length")
	}

	if f.version == 2 {
		if encrypted {
			var k []byte
			for i := uint32(0); i < 2; i++ {
				h := sha1.New()
				h.Write([]byte{0, 0, 0, byte(i)})
				h.Write([]byte(passphrase))
				k = h.Sum(k)
			}
			blk, _ := aes.NewCipher(k[:32])
			plain := make([]byte, len(priv))
			cipher.NewCBCDecrypter(blk, make([]byte, 16)).CryptBlocks(plain, priv)
			priv = plain
		}
		h := sha1.New()
		h.Write([]byte("putty-private-key-file-mac-key"))
		if encrypted {
			h.Write([]byte(passphrase))
		}
		macKey = h.Sum(nil)
	} else {
		if encrypted {
			var kdf func(pass, salt []byte, t, m uint32, p uint8, n uint32) []byte
			switch f.kdf {
			case "Argon2id":
				kdf = argon2.IDKey
			case "Argon2i":
				kdf = argon2.Key
			default:
				return nil, fmt.Errorf("unsupported key derivation %q", f.kdf)
			}
			d := kdf([]byte(passphrase), f.salt, f.passes, f.memory, uint8(f.par), 80)
			blk, _ := aes.NewCipher(d[:32])
			plain := make([]byte, len(priv))
			cipher.NewCBCDecrypter(blk, d[32:48]).CryptBlocks(plain, priv)
			priv = plain
			macKey = d[48:80]
		}
	}

	var signed []byte
	signed = append(signed, str([]byte(f.algorithm))...)
	signed = append(signed, str([]byte(f.encryption))...)
	signed = append(signed, str([]byte(f.comment))...)
	signed = append(signed, str(f.pub)...)
	signed = append(signed, str(priv)...)
	var want []byte
	if f.version == 2 {
		m := hmac.New(sha1.New, macKey)
		m.Write(signed)
		want = m.Sum(nil)
	} else {
		m := hmac.New(sha256.New, macKey)
		m.Write(signed)
		want = m.Sum(nil)
	}
	if subtle.ConstantTimeCompare(want, f.mac) != 1 {
		if encrypted {
			return nil, ErrPassphrase
		}
		return nil, errors.New("the file is corrupted (MAC mismatch)")
	}

	k := &Key{Comment: f.comment, Algorithm: f.algorithm, Encrypted: encrypted}
	pub := &reader{b: f.pub}
	prv := &reader{b: priv}
	if string(pub.str()) != f.algorithm {
		return nil, errors.New("public key does not match the key type")
	}
	switch {
	case f.algorithm == "ssh-rsa":
		e, n := pub.mpint(), pub.mpint()
		d, p, q := prv.mpint(), prv.mpint(), prv.mpint()
		if pub.err != nil || prv.err != nil {
			return nil, errors.New("invalid RSA key data")
		}
		if !e.IsInt64() {
			return nil, errors.New("invalid RSA public exponent")
		}
		rk := &rsa.PrivateKey{PublicKey: rsa.PublicKey{N: n, E: int(e.Int64())}, D: d, Primes: []*big.Int{p, q}}
		if err := rk.Validate(); err != nil {
			return nil, fmt.Errorf("invalid RSA key: %w", err)
		}
		rk.Precompute()
		k.Private = rk
	case strings.HasPrefix(f.algorithm, "ecdsa-sha2-nistp"):
		var curve elliptic.Curve
		switch strings.TrimPrefix(f.algorithm, "ecdsa-sha2-") {
		case "nistp256":
			curve = elliptic.P256()
		case "nistp384":
			curve = elliptic.P384()
		case "nistp521":
			curve = elliptic.P521()
		}
		_ = pub.str() // curve name
		point := pub.str()
		d := prv.mpint()
		if curve == nil || pub.err != nil || prv.err != nil {
			return nil, errors.New("invalid ECDSA key data")
		}
		x, y := elliptic.Unmarshal(curve, point)
		if x == nil {
			return nil, errors.New("invalid ECDSA public point")
		}
		ek := &ecdsa.PrivateKey{PublicKey: ecdsa.PublicKey{Curve: curve, X: x, Y: y}, D: d}
		if px, py := curve.ScalarBaseMult(d.Bytes()); px.Cmp(x) != 0 || py.Cmp(y) != 0 {
			return nil, errors.New("the private key does not match the public key")
		}
		k.Private = ek
	default:
		return nil, fmt.Errorf("key type %q is not supported (supported: RSA, ECDSA nistp256/384/521)", f.algorithm)
	}
	return k, nil
}

type reader struct {
	b   []byte
	err error
}

func (r *reader) str() []byte {
	if r.err != nil || len(r.b) < 4 {
		r.err = errors.New("short data")
		return nil
	}
	n := binary.BigEndian.Uint32(r.b)
	if uint32(len(r.b)-4) < n {
		r.err = errors.New("short data")
		return nil
	}
	v := r.b[4 : 4+n]
	r.b = r.b[4+n:]
	return v
}

func (r *reader) mpint() *big.Int {
	return new(big.Int).SetBytes(bytes.TrimLeft(r.str(), "\x00"))
}
