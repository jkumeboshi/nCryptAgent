package keyman

import (
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func newTestKM(cfg *KeyConfig) (*KeyManager, *Key) {
	k := &Key{Name: "t", config: cfg}
	km := &KeyManager{config: &KeyManagerConfig{}, Keys: map[string]*Key{"t": k}}
	return km, k
}

func TestModeFromLegacyConfig(t *testing.T) {
	_, free := newTestKM(&KeyConfig{NoPin: true})
	_, pin := newTestKM(&KeyConfig{NoPin: false})
	_, conf := newTestKM(&KeyConfig{NoPin: true, Mode: ModeConfirm})
	if free.Mode() != ModeFree || pin.Mode() != ModePin || conf.Mode() != ModeConfirm {
		t.Fatalf("unexpected modes %s %s %s", free.Mode(), pin.Mode(), conf.Mode())
	}
}

func TestUnknownModeFailsClosed(t *testing.T) {
	_, k := newTestKM(&KeyConfig{NoPin: true, Mode: "confrim"})
	if k.Mode() != ModeConfirm {
		t.Fatalf("unknown mode gave %s", k.Mode())
	}
}

func TestFreeAndPinNeverAsk(t *testing.T) {
	for _, cfg := range []*KeyConfig{{NoPin: true}, {NoPin: false}} {
		km, k := newTestKM(cfg)
		km.SetConfirmFunc(func(ConfirmRequest) ConfirmResult { t.Fatal("asked"); return ConfirmDeny })
		if err := km.authorize(k, ConnInfo{}); err != nil {
			t.Fatal(err)
		}
	}
}

func TestConfirmFailsClosedWithoutUI(t *testing.T) {
	km, k := newTestKM(&KeyConfig{NoPin: true, Mode: ModeConfirm})
	if err := km.authorize(k, ConnInfo{}); err != ErrConfirmUnavailable {
		t.Fatalf("got %v", err)
	}
}

func TestConfirmResults(t *testing.T) {
	cases := map[ConfirmResult]error{ConfirmAllow: nil, ConfirmDeny: ErrConfirmDenied, ConfirmTimedOut: ErrConfirmTimeout}
	for res, want := range cases {
		km, k := newTestKM(&KeyConfig{NoPin: true, Mode: ModeConfirm})
		km.SetConfirmFunc(func(ConfirmRequest) ConfirmResult { return res })
		if err := km.authorize(k, ConnInfo{}); err != want {
			t.Fatalf("result %d: got %v want %v", res, err, want)
		}
	}
}

func TestAskEveryTimeWithoutValidity(t *testing.T) {
	km, k := newTestKM(&KeyConfig{NoPin: true, Mode: ModeConfirm})
	var n int32
	km.SetConfirmFunc(func(ConfirmRequest) ConfirmResult { atomic.AddInt32(&n, 1); return ConfirmAllow })
	km.authorize(k, ConnInfo{})
	km.authorize(k, ConnInfo{})
	if n != 2 {
		t.Fatalf("asked %d times, want 2", n)
	}
}

func TestValidityRevokeAndFixedExpiry(t *testing.T) {
	km, k := newTestKM(&KeyConfig{NoPin: true, Mode: ModeConfirm, ConfirmValidity: 60})
	var n int32
	km.SetConfirmFunc(func(r ConfirmRequest) ConfirmResult {
		atomic.AddInt32(&n, 1)
		if r.Validity != 60*time.Second {
			t.Errorf("validity %v", r.Validity)
		}
		return ConfirmAllowTimed
	})
	km.authorize(k, ConnInfo{})
	first := k.ConfirmRemaining()
	if first <= 0 || first > 60*time.Second {
		t.Fatalf("remaining %v", first)
	}
	time.Sleep(20 * time.Millisecond)
	km.authorize(k, ConnInfo{}) // covered by validity, must not ask nor extend it
	if n != 1 || k.ConfirmRemaining() >= first {
		t.Fatalf("asked %d, remaining %v (first %v)", n, k.ConfirmRemaining(), first)
	}
	km.RevokeConfirmation(k)
	if k.ConfirmRemaining() != 0 {
		t.Fatal("not revoked")
	}
	km.authorize(k, ConnInfo{})
	if n != 2 {
		t.Fatalf("asked %d, want 2 after revoke", n)
	}
	// expiry
	k.confirmUntil = time.Now().Add(-time.Second)
	km.authorize(k, ConnInfo{})
	if n != 3 {
		t.Fatalf("asked %d, want 3 after expiry", n)
	}
}

func TestAllowOnceDoesNotGrantValidity(t *testing.T) {
	km, k := newTestKM(&KeyConfig{NoPin: true, Mode: ModeConfirm, ConfirmValidity: 60})
	var n int32
	km.SetConfirmFunc(func(ConfirmRequest) ConfirmResult { atomic.AddInt32(&n, 1); return ConfirmAllow })
	if err := km.authorize(k, ConnInfo{}); err != nil {
		t.Fatal(err)
	}
	if k.ConfirmRemaining() != 0 {
		t.Fatal("validity granted by \"allow once\"")
	}
	km.authorize(k, ConnInfo{})
	if n != 2 {
		t.Fatalf("asked %d times, want 2", n)
	}
}

func TestAllowTimedWithoutConfiguredValidityGrantsNothing(t *testing.T) {
	km, k := newTestKM(&KeyConfig{NoPin: true, Mode: ModeConfirm})
	km.SetConfirmFunc(func(ConfirmRequest) ConfirmResult { return ConfirmAllowTimed })
	if err := km.authorize(k, ConnInfo{}); err != nil || k.ConfirmRemaining() != 0 {
		t.Fatalf("err=%v remaining=%v", err, k.ConfirmRemaining())
	}
}

func TestDeniedDoesNotGrantValidity(t *testing.T) {
	km, k := newTestKM(&KeyConfig{NoPin: true, Mode: ModeConfirm, ConfirmValidity: 60})
	km.SetConfirmFunc(func(ConfirmRequest) ConfirmResult { return ConfirmDeny })
	km.authorize(k, ConnInfo{})
	if k.ConfirmRemaining() != 0 {
		t.Fatal("validity granted after deny")
	}
}

func TestOneWindowAtATime(t *testing.T) {
	km, k := newTestKM(&KeyConfig{NoPin: true, Mode: ModeConfirm})
	var cur, max int32
	km.SetConfirmFunc(func(ConfirmRequest) ConfirmResult {
		c := atomic.AddInt32(&cur, 1)
		for {
			m := atomic.LoadInt32(&max)
			if c <= m || atomic.CompareAndSwapInt32(&max, m, c) {
				break
			}
		}
		time.Sleep(10 * time.Millisecond)
		atomic.AddInt32(&cur, -1)
		return ConfirmDeny
	})
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); km.authorize(k, ConnInfo{}) }()
	}
	wg.Wait()
	if max != 1 {
		t.Fatalf("%d windows at once", max)
	}
}

func TestSetModeRules(t *testing.T) {
	_, nopin := newTestKM(&KeyConfig{NoPin: true})
	_, withpin := newTestKM(&KeyConfig{NoPin: false})
	if nopin.SetMode(ModePin, 0) == nil {
		t.Error("pin mode allowed on key without PIN")
	}
	if withpin.SetMode(ModeFree, 0) == nil {
		t.Error("free mode allowed on key with PIN")
	}
	if err := nopin.SetMode(ModeConfirm, 90); err != nil || nopin.ConfirmValiditySeconds() != 90 {
		t.Errorf("confirm: %v", err)
	}
}

func TestEnterAllowsOptionIsPassedToTheWindow(t *testing.T) {
	for _, enabled := range []bool{false, true} {
		km, k := newTestKM(&KeyConfig{NoPin: true, Mode: ModeConfirm})
		km.SetConfirmEnterAllows(enabled)
		var got bool
		km.SetConfirmFunc(func(r ConfirmRequest) ConfirmResult { got = r.EnterAllows; return ConfirmDeny })
		km.authorize(k, ConnInfo{})
		if got != enabled {
			t.Fatalf("option %v reached the window as %v", enabled, got)
		}
	}
}
