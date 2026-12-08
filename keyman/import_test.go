package keyman

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/crypto/ssh"
	"ncryptagent/ncrypt"
)

// Opt-in (touches the TPM and the Windows key stores, and cleans up after itself):
//
//	set NCRYPT_IMPORT_TEST=1
func TestImportPrivateKey(t *testing.T) {
	if os.Getenv("NCRYPT_IMPORT_TEST") == "" {
		t.Skip("set NCRYPT_IMPORT_TEST=1 to run")
	}
	km, err := NewKeyManager(filepath.Join(t.TempDir(), "config.json"))
	if err != nil {
		t.Fatal(err)
	}
	r2048, _ := rsa.GenerateKey(rand.Reader, 2048)
	r3072, _ := rsa.GenerateKey(rand.Reader, 3072)
	r4096, _ := rsa.GenerateKey(rand.Reader, 4096)
	e256, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	e384, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	e521, _ := ecdsa.GenerateKey(elliptic.P521(), rand.Reader)
	keys := map[string]interface{}{"rsa2048": r2048, "rsa3072": r3072, "rsa4096": r4096, "p256": e256, "p384": e384, "p521": e521}

	for _, prov := range []string{ncrypt.ProviderMSPlatform, "Microsoft Software Key Storage Provider"} {
		for name, priv := range keys {
			label := fmt.Sprintf("%s/%s", prov, name)
			want, _ := ssh.NewPublicKey(pubOf(priv))
			k, err := km.ImportPrivateKey("ncryptagent-test-"+name, prov, priv)
			if err != nil {
				t.Logf("%-62s import: %v", label, err)
				continue
			}
			sig, err := k.SignSSH([]byte("hello"))
			if err != nil {
				t.Errorf("%s: sign: %v", label, err)
			} else if err := want.Verify([]byte("hello"), sig); err != nil {
				t.Errorf("%s: signature does not verify with the ORIGINAL public key: %v", label, err)
			} else {
				t.Logf("%-62s import OK, signature verified with the original public key", label)
			}
			if err := km.DeleteKey(k, true); err != nil {
				t.Errorf("%s: cleanup: %v", label, err)
			}
		}
	}
}

func pubOf(priv interface{}) interface{} {
	switch k := priv.(type) {
	case *rsa.PrivateKey:
		return &k.PublicKey
	case *ecdsa.PrivateKey:
		return &k.PublicKey
	}
	return nil
}
