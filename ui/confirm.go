// Modifications Copyright 2026: confirmation window for signature requests.

package ui

import (
	"fmt"
	"path/filepath"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"

	"github.com/lxn/walk"
	. "github.com/lxn/walk/declarative"
	"github.com/lxn/win"

	"ncryptagent/keyman"
)

// Delay before "Consenti" becomes clickable, so a click or Enter aimed at another window
// at the moment this one appears cannot allow anything.
const allowEnableDelay = 500 * time.Millisecond

var (
	user32                  = syscall.NewLazyDLL("user32.dll")
	procFlashWindowEx       = user32.NewProc("FlashWindowEx")
	procAllowSetForeground  = user32.NewProc("AllowSetForegroundWindow")
	procIsWindow            = user32.NewProc("IsWindow")
	procKeybdEvent          = user32.NewProc("keybd_event")
	procSwitchToThisWindow  = user32.NewProc("SwitchToThisWindow")
	confirmDialogInProgress int32
)

// runOnUI runs f on the UI thread and waits for it, at most timeout.
func runOnUI(mkw *ManageKeysWindow, timeout time.Duration, f func()) bool {
	done := make(chan struct{})
	mkw.Synchronize(func() {
		f()
		close(done)
	})
	select {
	case <-done:
		return true
	case <-time.After(timeout):
		return false
	}
}

// installConfirmFunc makes the key manager ask the user through a window, and use the same
// "bring to front" logic for the window that owns the PIN prompt.
func installConfirmFunc(km *keyman.KeyManager, mkw *ManageKeysWindow) {
	keyman.FocusHooks.Take = func(hwnd uintptr) (previous uintptr) {
		runOnUI(mkw, 3*time.Second, func() {
			previous = uintptr(win.GetForegroundWindow())
			forceForeground(win.HWND(hwnd), true)
		})
		return previous
	}
	keyman.FocusHooks.Restore = func(hwnd, previous uintptr) {
		runOnUI(mkw, 3*time.Second, func() {
			h := win.HWND(hwnd)
			win.SetWindowPos(h, win.HWND_NOTOPMOST, 0, 0, 0, 0, win.SWP_NOMOVE|win.SWP_NOSIZE|win.SWP_NOACTIVATE)
			win.ShowWindow(h, win.SW_HIDE)
			if previous != 0 && previous != hwnd && isWindow(win.HWND(previous)) {
				forceForeground(win.HWND(previous), false)
			}
		})
	}

	km.SetConfirmFunc(func(req keyman.ConfirmRequest) keyman.ConfirmResult {
		return showConfirm(mkw, req)
	})
}

// showConfirm is called from listener goroutines: it opens the window on the UI thread and
// waits for the answer. Anything that is not an explicit "Consenti" is a refusal.
func showConfirm(mkw *ManageKeysWindow, req keyman.ConfirmRequest) keyman.ConfirmResult {
	resCh := make(chan keyman.ConfirmResult, 1)
	var abandoned int32

	mkw.Synchronize(func() {
		if atomic.LoadInt32(&abandoned) != 0 {
			resCh <- keyman.ConfirmTimedOut
			return
		}
		resCh <- runConfirmDialog(mkw, req)
	})

	// Safety net: if the UI thread is stuck, give up shortly after the timeout.
	grace := 10 * time.Second
	var timeout <-chan time.Time
	if req.Timeout > 0 {
		timeout = time.After(req.Timeout + grace)
	} else {
		timeout = make(chan time.Time) // never
	}
	select {
	case r := <-resCh:
		return r
	case <-timeout:
		atomic.StoreInt32(&abandoned, 1)
		return keyman.ConfirmTimedOut
	}
}

func runConfirmDialog(mkw *ManageKeysWindow, req keyman.ConfirmRequest) keyman.ConfirmResult {
	atomic.AddInt32(&confirmDialogInProgress, 1)
	defer atomic.AddInt32(&confirmDialogInProgress, -1)

	result := keyman.ConfirmDeny
	var (
		dlg           *walk.Dialog
		allowBtn      *walk.PushButton // allow this request only
		allowTimedBtn *walk.PushButton // allow and remember for the validity period
		denyBtn       *walk.PushButton
		countdown     *walk.Label
	)

	client := "non disponibile"
	clientPath := ""
	if req.Conn.PID != 0 {
		client = fmt.Sprintf("PID %d", req.Conn.PID)
		if exe := req.Conn.ClientExe(); exe != "" {
			client = fmt.Sprintf("%s (PID %d)", filepath.Base(exe), req.Conn.PID)
			clientPath = exe
		}
	}
	source := req.Conn.Listener
	if source == "" {
		source = "sconosciuta"
	}

	timedText, timedButtonText := "", ""
	validityText := "\"Consenti una volta\" vale solo per questa richiesta."
	if req.Validity > 0 {
		timedText = "Consenti per " + formatDuration(req.Validity)
		timedButtonText = "Consenti &per " + formatDuration(req.Validity) // Alt+P
		validityText = fmt.Sprintf("\"Consenti una volta\" vale solo per questa richiesta. \"%s\" permette altre firme con questa chiave, senza chiedere di nuovo, per %s.", timedText, formatDuration(req.Validity))
	}

	rows := []Widget{
		Label{Text: "Chiave:"}, Label{Text: req.KeyName},
		Label{Text: "Impronta:"}, LineEdit{Text: req.Fingerprint, ReadOnly: true},
		Label{Text: "Ora:"}, Label{Text: req.Time.Format("15:04:05")},
		Label{Text: "Origine:"}, Label{Text: source},
		Label{Text: "Programma:"}, Label{Text: client},
	}
	if clientPath != "" {
		rows = append(rows, Label{Text: "Percorso:"}, Label{Text: clientPath})
	}

	err := Dialog{
		AssignTo:      &dlg,
		Title:         "nCryptAgent - Richiesta di firma",
		MinSize:       Size{Width: 520},
		Layout:        VBox{},
		DefaultButton: &denyBtn, // Enter = refuse
		CancelButton:  &denyBtn, // Esc = refuse
		Children: []Widget{
			Label{Text: "Un programma chiede di usare questa chiave per firmare.", Font: Font{PointSize: 10, Bold: true}},
			Composite{Layout: Grid{Columns: 2}, Children: rows},
			Label{Text: validityText, MinSize: Size{Width: 480}},
			Label{AssignTo: &countdown},
			Composite{
				Layout: HBox{MarginsZero: true},
				Children: []Widget{
					HSpacer{},
					PushButton{
						AssignTo: &allowBtn,
						Text:     "Consenti &una volta",
						Enabled:  false,
						OnClicked: func() {
							result = keyman.ConfirmAllow
							dlg.Close(walk.DlgCmdOK)
						},
					},
					PushButton{
						AssignTo: &allowTimedBtn,
						Text:     timedButtonText,
						Enabled:  false,
						Visible:  req.Validity > 0,
						OnClicked: func() {
							result = keyman.ConfirmAllowTimed
							dlg.Close(walk.DlgCmdOK)
						},
					},
					PushButton{
						AssignTo: &denyBtn,
						Text:     "Ri&fiuta",
						OnClicked: func() {
							result = keyman.ConfirmDeny
							dlg.Close(walk.DlgCmdCancel)
						},
					},
				},
			},
		},
	}.Create(nil)
	if err != nil || dlg == nil {
		return keyman.ConfirmDeny // cannot ask: refuse
	}
	defer dlg.Dispose()

	// Always on top and in front.
	win.SetWindowLong(dlg.Handle(), win.GWL_EXSTYLE, win.GetWindowLong(dlg.Handle(), win.GWL_EXSTYLE)|win.WS_EX_TOPMOST)
	dlg.Starting().Attach(func() {
		forceForeground(dlg.Handle(), true)
	})

	done := make(chan struct{})
	deadline := time.Now().Add(req.Timeout)
	timedOut := false

	started := time.Now()
	update := func() {
		// Windows sometimes refuses the first attempt: retry during the first seconds.
		if since := time.Since(started); since > 300*time.Millisecond && since < 3*time.Second && win.GetForegroundWindow() != dlg.Handle() {
			forceForeground(dlg.Handle(), true)
		}
		if req.Timeout <= 0 {
			countdown.SetText("")
			return
		}
		left := time.Until(deadline)
		if left <= 0 {
			timedOut = true
			result = keyman.ConfirmTimedOut
			dlg.Close(walk.DlgCmdCancel)
			return
		}
		countdown.SetText(fmt.Sprintf("Rifiuto automatico tra %d s", int(left.Round(time.Second)/time.Second)))
	}
	update()

	go func() {
		enable := time.After(allowEnableDelay)
		tick := time.NewTicker(250 * time.Millisecond)
		defer tick.Stop()
		for {
			select {
			case <-done:
				return
			case <-enable:
				enable = nil
				mkw.Synchronize(func() {
					select {
					case <-done:
					default:
						allowBtn.SetEnabled(true)
						allowTimedBtn.SetEnabled(true)
					}
				})
			case <-tick.C:
				mkw.Synchronize(func() {
					select {
					case <-done:
					default:
						update()
					}
				})
			}
		}
	}()

	dlg.Run()
	close(done)

	if timedOut {
		return keyman.ConfirmTimedOut
	}
	return result
}

func formatDuration(d time.Duration) string {
	s := int(d.Round(time.Second) / time.Second)
	if s >= 60 && s%60 == 0 {
		return fmt.Sprintf("%d min", s/60)
	}
	if s > 60 {
		return fmt.Sprintf("%d min %d s", s/60, s%60)
	}
	return fmt.Sprintf("%d s", s)
}

func isWindow(h win.HWND) bool {
	r, _, _ := procIsWindow.Call(uintptr(h))
	return r != 0
}

type flashInfo struct {
	cbSize    uint32
	hwnd      win.HWND
	dwFlags   uint32
	uCount    uint32
	dwTimeout uint32
}

// forceForeground brings a window to the front and keeps it on top. Windows may refuse to
// move focus to a background process, so the input of the foreground thread is attached
// temporarily; if that still fails, the taskbar button flashes.
func forceForeground(hwnd win.HWND, topmost bool) {
	procAllowSetForeground.Call(^uintptr(0)) // ASFW_ANY

	me := win.GetCurrentThreadId()
	fg := win.GetForegroundWindow()
	var fgThread uint32
	if fg != 0 {
		fgThread = win.GetWindowThreadProcessId(fg, nil)
	}
	if fgThread != 0 && fgThread != me {
		win.AttachThreadInput(int32(fgThread), int32(me), true)
		defer win.AttachThreadInput(int32(fgThread), int32(me), false)
	}

	if win.IsIconic(hwnd) {
		win.ShowWindow(hwnd, win.SW_RESTORE)
	} else {
		win.ShowWindow(hwnd, win.SW_SHOW)
	}
	if topmost {
		win.SetWindowPos(hwnd, win.HWND_TOPMOST, 0, 0, 0, 0, win.SWP_NOMOVE|win.SWP_NOSIZE|win.SWP_SHOWWINDOW)
	}
	win.BringWindowToTop(hwnd)
	win.SetForegroundWindow(hwnd)

	if win.GetForegroundWindow() != hwnd {
		// A synthetic Alt press makes Windows accept the foreground change from a
		// background process.
		const vkMenu, keyEventKeyUp = 0x12, 0x2
		procKeybdEvent.Call(vkMenu, 0, 0, 0)
		procKeybdEvent.Call(vkMenu, 0, keyEventKeyUp, 0)
		win.SetForegroundWindow(hwnd)
	}
	if win.GetForegroundWindow() != hwnd {
		procSwitchToThisWindow.Call(uintptr(hwnd), 1)
	}

	if win.GetForegroundWindow() != hwnd {
		const flashwAll, flashwTimerNoFG = 3, 12
		fi := flashInfo{hwnd: hwnd, dwFlags: flashwAll | flashwTimerNoFG, uCount: 5}
		fi.cbSize = uint32(unsafe.Sizeof(fi))
		procFlashWindowEx.Call(uintptr(unsafe.Pointer(&fi)))
	}
}
