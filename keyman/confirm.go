// Modifications Copyright 2026: per-key confirmation on sign (see CHANGES.md).

package keyman

import (
	"errors"
	"fmt"
	"log"
	"syscall"
	"time"
	"unsafe"
)

// Key usage modes.
const (
	// ModeFree signs without asking anything (key without PIN).
	ModeFree = "free"
	// ModeConfirm asks the user to allow every use, optionally remembering the answer
	// for a fixed validity period.
	ModeConfirm = "confirm"
	// ModePin relies on the PIN of the key (existing behaviour).
	ModePin = "pin"

	// DefaultConfirmRequestTimeout is used when no request timeout is configured.
	DefaultConfirmRequestTimeout = 30
	// MaxConfirmRequestTimeout is the upper bound for the request timeout, in seconds.
	MaxConfirmRequestTimeout = 600
)

var (
	ErrConfirmDenied      = errors.New("signature refused by the user")
	ErrConfirmTimeout     = errors.New("confirmation request timed out")
	ErrConfirmUnavailable = errors.New("confirmation window not available")
	ErrKeyDisabled        = errors.New("the key is disabled")
)

// ConnInfo describes where a request comes from.
type ConnInfo struct {
	Listener string // "Pageant", "Named Pipe", ...
	PID      uint32 // client process id, 0 if unknown
}

// ClientExe returns the executable name of the client process, if known.
func (ci ConnInfo) ClientExe() string {
	if ci.PID == 0 {
		return ""
	}
	return processImageName(ci.PID)
}

type ConfirmResult int

const (
	ConfirmDeny ConfirmResult = iota
	// ConfirmAllow allows this request only ("Allow once").
	ConfirmAllow
	ConfirmTimedOut
	// ConfirmAllowTimed allows this request and starts the validity period of the key
	// ("Allow for N s"). Only valid when the request had a validity.
	ConfirmAllowTimed
)

// ConfirmRequest is what the UI shows to the user.
type ConfirmRequest struct {
	KeyName     string
	Fingerprint string
	Time        time.Time
	Conn        ConnInfo
	Timeout     time.Duration // 0 = none
	EnterAllows bool          // Enter in the window allows once (otherwise Enter denies)
	Validity    time.Duration // length of the "allow for N seconds" choice; 0 = that choice is not offered
}

// ConfirmFunc shows the confirmation window and blocks until the user answers or the
// timeout expires. It must never return an allow result unless the user allowed explicitly.
type ConfirmFunc func(req ConfirmRequest) ConfirmResult

// Mode returns the effective usage mode of the key. Old configs without "mode" keep
// their behaviour: no PIN -> free, PIN -> pin. An unknown value (a typo in the file)
// fails closed: the key asks for confirmation.
func (k *Key) Mode() string {
	switch k.config.Mode {
	case ModeFree, ModeConfirm, ModePin:
		return k.config.Mode
	case "":
	default:
		return ModeConfirm
	}
	if k.config.NoPin {
		return ModeFree
	}
	return ModePin
}

// FocusHooks let the UI bring the window that owns the PIN prompt to the front. They run on
// the thread of that window, which the code in this package (called from listener
// goroutines) cannot do reliably. Left nil, the older focus code is used.
var FocusHooks struct {
	// Take shows hwnd in front of everything and returns the window that had the focus.
	Take func(hwnd uintptr) (previous uintptr)
	// Restore hides hwnd and gives the focus back to previous.
	Restore func(hwnd, previous uintptr)
}

// NoPinKey reports whether the key has no PIN of its own.
func (k *Key) NoPinKey() bool { return k.config.NoPin }

// ConfirmValiditySeconds is the configured validity of an allowed confirmation.
func (k *Key) ConfirmValiditySeconds() int {
	if k.config.ConfirmValidity < 0 {
		return 0
	}
	return k.config.ConfirmValidity
}

// SetMode changes the usage mode and validity (call SaveConfig afterwards).
func (k *Key) SetMode(mode string, validity int) error {
	switch mode {
	case ModeFree, ModeConfirm, ModePin:
	default:
		return fmt.Errorf("invalid mode %q", mode)
	}
	if validity < 0 {
		validity = 0
	}
	if mode == ModeFree && !k.config.NoPin {
		return fmt.Errorf("key \"%s\" has a PIN: it cannot be used in free mode", k.Name)
	}
	if mode == ModePin && k.config.NoPin {
		return fmt.Errorf("key \"%s\" has no PIN: PIN mode is not available", k.Name)
	}
	k.config.Mode = mode
	k.config.ConfirmValidity = validity
	if mode != ModeConfirm {
		k.revokeConfirmation()
	}
	return nil
}

// ConfirmRemaining returns the time left in the current confirmation validity (0 if none).
func (k *Key) ConfirmRemaining() time.Duration {
	k.confirmMu.Lock()
	defer k.confirmMu.Unlock()
	if d := time.Until(k.confirmUntil); d > 0 {
		return d
	}
	return 0
}

func (k *Key) revokeConfirmation() {
	k.confirmMu.Lock()
	k.confirmUntil = time.Time{}
	k.confirmMu.Unlock()
}

func (k *Key) grantConfirmation(d time.Duration) {
	k.confirmMu.Lock()
	k.confirmUntil = time.Now().Add(d) // fixed from the confirmation, never extended by use
	k.confirmMu.Unlock()
}

// RevokeConfirmation cancels the validity period of a key: the next use asks again.
func (km *KeyManager) RevokeConfirmation(k *Key) {
	k.revokeConfirmation()
	log.Printf("Confirmation validity of %s revoked", k.Name)
}

// RevokeAllConfirmations cancels the validity of every key.
func (km *KeyManager) RevokeAllConfirmations() {
	for _, k := range km.KeysList() {
		k.revokeConfirmation()
	}
}

func (km *KeyManager) SetConfirmFunc(f ConfirmFunc) {
	km.confirmFn = f
}

func (km *KeyManager) ConfirmRequestTimeout() int {
	t := km.config.ConfirmRequestTimeout
	if t <= 0 {
		return DefaultConfirmRequestTimeout
	}
	if t > MaxConfirmRequestTimeout {
		return MaxConfirmRequestTimeout
	}
	return t
}

// ConfirmEnterAllows reports whether Enter allows once in the confirmation window.
func (km *KeyManager) ConfirmEnterAllows() bool { return km.config.ConfirmEnterAllows }

func (km *KeyManager) SetConfirmEnterAllows(v bool) { km.config.ConfirmEnterAllows = v }

func (km *KeyManager) SetConfirmRequestTimeout(seconds int) {
	km.config.ConfirmRequestTimeout = seconds
}

// authorize checks if k may be used now. Keys not in confirm mode are always authorized
// here (their own protections, e.g. the PIN, apply later). Only one confirmation window
// is shown at a time: concurrent requests wait their turn, and a validity period granted
// meanwhile covers them.
func (km *KeyManager) authorize(k *Key, info ConnInfo) error {
	if k.Disabled() {
		return ErrKeyDisabled // checked first, for every mode
	}
	if k.Mode() != ModeConfirm {
		return nil
	}

	km.confirmMu.Lock()
	defer km.confirmMu.Unlock()

	if rem := k.ConfirmRemaining(); rem > 0 {
		log.Printf("Sign with %s authorized by confirmation still valid for %s", k.Name, rem.Round(time.Second))
		return nil
	}

	fn := km.confirmFn
	if fn == nil {
		return ErrConfirmUnavailable // fail closed
	}

	validity := time.Duration(k.ConfirmValiditySeconds()) * time.Second
	switch fn(ConfirmRequest{
		KeyName:     k.Name,
		Fingerprint: k.SSHPublicKeyFingerprint(),
		Time:        time.Now(),
		Conn:        info,
		Timeout:     time.Duration(km.ConfirmRequestTimeout()) * time.Second,
		Validity:    validity,
		EnterAllows: km.ConfirmEnterAllows(),
	}) {
	case ConfirmAllow:
		return nil
	case ConfirmAllowTimed:
		if validity > 0 {
			k.grantConfirmation(validity)
		}
		return nil
	case ConfirmTimedOut:
		return ErrConfirmTimeout
	default:
		return ErrConfirmDenied
	}
}

var (
	kernel32                = syscall.NewLazyDLL("kernel32.dll")
	procOpenProcess         = kernel32.NewProc("OpenProcess")
	procCloseHandle         = kernel32.NewProc("CloseHandle")
	procQueryFullImageNameW = kernel32.NewProc("QueryFullProcessImageNameW")
)

// processImageName returns the full path of the executable of a process, or "".
func processImageName(pid uint32) string {
	const processQueryLimitedInformation = 0x1000
	h, _, _ := procOpenProcess.Call(processQueryLimitedInformation, 0, uintptr(pid))
	if h == 0 {
		return ""
	}
	defer procCloseHandle.Call(h)

	buf := make([]uint16, 1024)
	size := uint32(len(buf))
	r, _, _ := procQueryFullImageNameW.Call(h, 0, uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&size)))
	if r == 0 {
		return ""
	}
	return syscall.UTF16ToString(buf[:size])
}

// Disabled reports whether the key is switched off.
func (k *Key) Disabled() bool { return k.config != nil && k.config.Disabled }

// SetKeyDisabled switches a key off or on and saves the configuration. Disabling also
// revokes a confirmation that is still valid, so enabling the key later asks again.
func (km *KeyManager) SetKeyDisabled(k *Key, disabled bool) error {
	if k.config == nil {
		return fmt.Errorf("key without configuration")
	}
	old := k.config.Disabled
	k.config.Disabled = disabled
	if disabled {
		km.RevokeConfirmation(k)
	}
	if err := km.SaveConfig(); err != nil {
		k.config.Disabled = old
		return err
	}
	return nil
}
