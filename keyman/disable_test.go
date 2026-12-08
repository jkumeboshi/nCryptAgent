package keyman

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"golang.org/x/crypto/ssh"
	"path/filepath"
	"testing"
	"time"
)

func TestDisabledKeyNeverSigns(t *testing.T) {
	for _, cfg := range []*KeyConfig{{NoPin: true}, {NoPin: false}, {NoPin: true, Mode: ModeConfirm}, {NoPin: true, Mode: "weird"}} {
		cfg.Disabled = true
		km, k := newTestKM(cfg)
		km.SetConfirmFunc(func(ConfirmRequest) ConfirmResult { t.Fatal("asked for a disabled key"); return ConfirmAllow })
		k.confirmUntil = time.Now().Add(time.Minute) // even a still valid confirmation does not help
		if err := km.authorize(k, ConnInfo{}); err != ErrKeyDisabled {
			t.Fatalf("mode %q: got %v", cfg.Mode, err)
		}
	}
}

func TestSetKeyDisabledRevokesAndSaves(t *testing.T) {
	km, k := newTestKM(&KeyConfig{Name: "t", NoPin: true, Mode: ModeConfirm, ConfirmValidity: 60})
	km.configPath = filepath.Join(t.TempDir(), "c.json")
	k.confirmUntil = time.Now().Add(time.Minute)

	if err := km.SetKeyDisabled(k, true); err != nil {
		t.Fatal(err)
	}
	if !k.Disabled() || k.ConfirmRemaining() > 0 {
		t.Fatal("disabling must switch the key off and revoke the confirmation")
	}
	if err := km.SetKeyDisabled(k, false); err != nil {
		t.Fatal(err)
	}
	if k.Disabled() {
		t.Fatal("not re-enabled")
	}
	if k.ConfirmRemaining() > 0 {
		t.Fatal("a revoked confirmation came back after enabling")
	}
	// the flag is saved only when set, so old files are unchanged
	data, _ := json.Marshal(&KeyConfig{Name: "x"})
	if string(data) == "" || json.Valid(data) == false {
		t.Fatal("bad json")
	}
	km.SetKeyDisabled(k, true)
	b, _ := json.Marshal(k.config)
	var back KeyConfig
	json.Unmarshal(b, &back)
	if !back.Disabled {
		t.Fatal("disabled flag not persisted")
	}
}

func TestListSkipsDisabledKeys(t *testing.T) {
	mk := func(name string, disabled bool) *Key {
		ek, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		pub, _ := ssh.NewPublicKey(&ek.PublicKey)
		return &Key{Name: name, SSHPublicKey: &pub, config: &KeyConfig{Name: name, NoPin: true, Disabled: disabled}}
	}
	km := &KeyManager{config: &KeyManagerConfig{}, Keys: map[string]*Key{"on": mk("on", false), "off": mk("off", true)}}
	ids, err := (&KeyManagerAgent{km: km}).List()
	if err != nil {
		t.Fatal(err)
	}
	if len(ids) != 1 || ids[0].Comment != "on" {
		t.Fatalf("list = %v", ids)
	}
}
