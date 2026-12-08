// Modifications Copyright 2026: import of an existing private key into a CNG provider.

package ncrypt

import (
	"crypto/ecdsa"
	"crypto/rsa"
	"encoding/binary"
	"fmt"
	"unsafe"

	"golang.org/x/sys/windows"
)

var procNCryptImportKey = nCrypt.MustFindProc("NCryptImportKey")

const (
	ncryptBufferPKCSKeyName = 45   // NCRYPTBUFFER_PKCS_KEY_NAME
	ncryptOverwriteKeyFlag  = 0x80 // NCRYPT_OVERWRITE_KEY_FLAG
)

type ncryptBuffer struct {
	cb  uint32
	typ uint32
	pv  unsafe.Pointer
}

type ncryptBufferDesc struct {
	ver uint32
	n   uint32
	b   *ncryptBuffer
}

// NCryptImportKey imports a plaintext key blob as a persisted key with the given name.
func NCryptImportKey(provider uintptr, blobType string, blob []byte, keyName string) (uintptr, error) {
	name := windows.StringToUTF16(keyName)
	buf := ncryptBuffer{cb: uint32(len(name) * 2), typ: ncryptBufferPKCSKeyName, pv: unsafe.Pointer(&name[0])}
	desc := ncryptBufferDesc{n: 1, b: &buf}
	var kh uintptr
	r, _, err := procNCryptImportKey.Call(provider, 0, uintptr(unsafe.Pointer(wide(blobType))),
		uintptr(unsafe.Pointer(&desc)), uintptr(unsafe.Pointer(&kh)),
		uintptr(unsafe.Pointer(&blob[0])), uintptr(len(blob)), 0)
	if r != 0 {
		return 0, fmt.Errorf("NCryptImportKey returned %v: %v", errNoToStr(uint32(r)), err)
	}
	return kh, nil
}

func padBE(b []byte, size int) []byte {
	out := make([]byte, size)
	copy(out[size-len(b):], b)
	return out
}

// RSAPrivateBlob returns BCRYPT_RSAFULLPRIVATE_BLOB for the key.
func RSAPrivateBlob(k *rsa.PrivateKey) (blobType string, blob []byte) {
	n := (k.N.BitLen() + 7) / 8
	h := (n + 1) / 2
	e := []byte{byte(k.E >> 24), byte(k.E >> 16), byte(k.E >> 8), byte(k.E)}
	for len(e) > 1 && e[0] == 0 {
		e = e[1:]
	}
	hdr := make([]byte, 24)
	binary.LittleEndian.PutUint32(hdr[0:], 0x33415352) // "RSA3"
	binary.LittleEndian.PutUint32(hdr[4:], uint32(k.N.BitLen()))
	binary.LittleEndian.PutUint32(hdr[8:], uint32(len(e)))
	binary.LittleEndian.PutUint32(hdr[12:], uint32(n))
	binary.LittleEndian.PutUint32(hdr[16:], uint32(h))
	binary.LittleEndian.PutUint32(hdr[20:], uint32(h))
	out := append(hdr, e...)
	out = append(out, padBE(k.N.Bytes(), n)...)
	out = append(out, padBE(k.Primes[0].Bytes(), h)...)
	out = append(out, padBE(k.Primes[1].Bytes(), h)...)
	out = append(out, padBE(k.Precomputed.Dp.Bytes(), h)...)
	out = append(out, padBE(k.Precomputed.Dq.Bytes(), h)...)
	out = append(out, padBE(k.Precomputed.Qinv.Bytes(), h)...)
	out = append(out, padBE(k.D.Bytes(), n)...)
	return "RSAFULLPRIVATEBLOB", out
}

// ECCPrivateBlob returns BCRYPT_ECCPRIVATE_BLOB for a NIST P-256/384/521 key and the
// matching CNG algorithm name.
func ECCPrivateBlob(k *ecdsa.PrivateKey) (alg string, blobType string, blob []byte, err error) {
	var magic uint32
	var size int
	switch k.Curve.Params().BitSize {
	case 256:
		alg, magic, size = ALG_ECDSA_P256, 0x32534345, 32
	case 384:
		alg, magic, size = ALG_ECDSA_P384, 0x34534345, 48
	case 521:
		alg, magic, size = ALG_ECDSA_P521, 0x36534345, 66
	default:
		return "", "", nil, fmt.Errorf("unsupported curve %s", k.Curve.Params().Name)
	}
	hdr := make([]byte, 8)
	binary.LittleEndian.PutUint32(hdr[0:], magic)
	binary.LittleEndian.PutUint32(hdr[4:], uint32(size))
	out := append(hdr, padBE(k.X.Bytes(), size)...)
	out = append(out, padBE(k.Y.Bytes(), size)...)
	out = append(out, padBE(k.D.Bytes(), size)...)
	return alg, "ECCPRIVATEBLOB", out, nil
}
