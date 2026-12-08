package keyman

import (
	"path/filepath"
	"testing"
)

func TestRenameKey(t *testing.T) {
	km := &KeyManager{config: &KeyManagerConfig{}, configPath: filepath.Join(t.TempDir(), "c.json"), Keys: map[string]*Key{}}
	a := &Key{Name: "a", config: &KeyConfig{Name: "a", NoPin: true, Mode: ModeConfirm, ConfirmValidity: 60}}
	b := &Key{Name: "b", config: &KeyConfig{Name: "b", NoPin: true}}
	km.Keys["a"], km.Keys["b"] = a, b

	if err := km.RenameKey(a, "  new name "); err != nil {
		t.Fatal(err)
	}
	if km.Keys["new name"] != a || km.Keys["a"] != nil || a.Name != "new name" || a.config.Name != "new name" {
		t.Fatal("rename not applied")
	}
	if a.Mode() != ModeConfirm || a.ConfirmValiditySeconds() != 60 {
		t.Fatal("settings were lost")
	}
	for _, bad := range []string{"", "   ", "b"} {
		if err := km.RenameKey(a, bad); err == nil {
			t.Fatalf("%q accepted", bad)
		}
	}
	if a.Name != "new name" || len(km.Keys) != 2 {
		t.Fatal("a rejected rename changed something")
	}
	if err := km.RenameKey(a, "new name"); err != nil {
		t.Fatal("same name should be a no-op")
	}
}

func TestKeysListIsAlphabetical(t *testing.T) {
	km := &KeyManager{config: &KeyManagerConfig{}, Keys: map[string]*Key{}}
	for _, n := range []string{"zeta", "Beta", "alpha", "bit4id", "Alpha2"} {
		km.Keys[n] = &Key{Name: n, config: &KeyConfig{Name: n}}
	}
	want := []string{"alpha", "Alpha2", "Beta", "bit4id", "zeta"}
	for run := 0; run < 20; run++ {
		got := km.KeysList()
		for i, k := range got {
			if k.Name != want[i] {
				t.Fatalf("run %d: position %d is %s, want %s", run, i, k.Name, want[i])
			}
		}
	}
}
