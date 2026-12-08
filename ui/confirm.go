// Modifications Copyright 2026: confirmation window for signature requests.

package ui

import (
	"fmt"
	"path/filepath"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"

	"github.com/lxn/walk"
	. "github.com/lxn/walk/declarative"
	"github.com/lxn/win"

	"ncryptagent/keyman"
)

// Delay before the allow buttons become clickable, so a click or Enter aimed at another window
// at the moment this one appears cannot allow anything.
const allowEnableDelay = 500 * time.Millisecond

var (
	user32                  = syscall.NewLazyDLL("user32.dll")
	procFlashWindowEx       = user32.NewProc("FlashWindowEx")
	procAllowSetForeground  = user32.NewProc("AllowSetForegroundWindow")
	procIsWindow            = user32.NewProc("IsWindow")
	procKeybdEvent          = user32.NewProc("keybd_event")
	procSwitchToThisWindow  = user32.NewProc("SwitchToThisWindow")
	procMonitorFromPoint    = user32.NewProc("MonitorFromPoint")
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
// waits for the answer. Anything that is not an explicit allow is a refusal.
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

	client := "not available"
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
		source = "unknown"
	}

	timedText, timedButtonText := "", ""
	validityText := "'Allow once' applies to this request only."
	if req.Validity > 0 {
		timedText = "Allow for " + formatDuration(req.Validity)
		timedButtonText = "Allow &for " + formatDuration(req.Validity) // Alt+F
		validityText = fmt.Sprintf("'Allow once' applies to this request only. '%s' allows further signatures with this key, without asking again, for %s.", timedText, formatDuration(req.Validity))
	}

	rows := []Widget{
		Label{Text: "Fingerprint:"}, LineEdit{Text: req.Fingerprint, ReadOnly: true},
		Label{Text: "Time:"}, Label{Text: req.Time.Format("15:04:05")},
		Label{Text: "Source:"}, Label{Text: source},
		Label{Text: "Program:"}, Label{Text: client},
	}
	if clientPath != "" {
		rows = append(rows, Label{Text: "Path:"}, Label{Text: clientPath})
	}

	defaultBtn := &denyBtn
	hint := "Enter or Esc: deny"
	if req.EnterAllows {
		defaultBtn = &allowBtn
		hint = "Enter: allow once - Esc: deny"
	}

	err := Dialog{
		AssignTo:      &dlg,
		Title:         "nCryptAgent - Signature request",
		Icon:          appIcon(),
		MinSize:       Size{Width: 520},
		Layout:        VBox{},
		DefaultButton: defaultBtn, // Enter: deny, or allow once if the user enabled it
		CancelButton:  &denyBtn,   // Esc = refuse
		Children: []Widget{
			Label{Text: "A program is asking to sign with this key:", Font: Font{PointSize: 10}},
			// The key name is what the user must notice: big, on a dark banner.
			Composite{
				Background: SolidColorBrush{Color: walk.RGB(31, 58, 95)},
				Layout:     VBox{Margins: Margins{Left: 12, Top: 14, Right: 12, Bottom: 14}},
				Children: []Widget{
					Label{
						Text:          req.KeyName,
						TextColor:     walk.RGB(255, 255, 255),
						Font:          Font{Family: "Segoe UI", PointSize: keyNameFontSize(req.KeyName), Bold: true},
						TextAlignment: AlignCenter,
						EllipsisMode:  EllipsisEnd,
						MinSize:       Size{Width: 480},
					},
				},
			},
			Composite{Layout: Grid{Columns: 2}, Children: rows},
			Label{Text: validityText, MinSize: Size{Width: 480}},
			Label{AssignTo: &countdown},
			Label{Text: hint},
			Composite{
				Layout: HBox{MarginsZero: true},
				Children: []Widget{
					HSpacer{},
					PushButton{
						AssignTo: &allowBtn,
						Text:     "Allow &once",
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
						Text:     "&Deny",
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
		centerOnActiveMonitor(dlg.Handle(), win.GetForegroundWindow())
		forceForeground(dlg.Handle(), true)
		denyBtn.SetFocus() // safe initial focus; moved to "allow once" below if the user chose so
	})

	// Enter presses the button that has the focus (the dialog manager of the toolkit only
	// knows the default button).
	removeHook := installEnterHook(dlg.Handle(), allowBtn, allowTimedBtn, denyBtn)
	defer removeHook()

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
		countdown.SetText(fmt.Sprintf("Automatic denial in %d s", int(left.Round(time.Second)/time.Second)))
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
						if req.EnterAllows && denyBtn.Focused() {
							allowBtn.SetFocus() // Enter option on: the focus starts on "allow once"
						}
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

var (
	procSetWindowsHookEx    = user32.NewProc("SetWindowsHookExW")
	procUnhookWindowsHookEx = user32.NewProc("UnhookWindowsHookEx")
	procCallNextHookEx      = user32.NewProc("CallNextHookEx")

	enterHookOnce sync.Once
	enterHookProc uintptr
	enterTarget   struct {
		dlg     win.HWND
		buttons []*walk.PushButton
	}
)

const (
	whGetMessage = 3
	pmRemove     = 1
	wmNull       = 0
)

// installEnterHook makes Enter press the focused button of the dialog. The hook runs on the
// UI thread (the thread of the dialog) and is removed by the returned function.
func installEnterHook(dlg win.HWND, buttons ...*walk.PushButton) (remove func()) {
	enterHookOnce.Do(func() {
		enterHookProc = syscall.NewCallback(func(code, wParam, lParam uintptr) uintptr {
			if int32(code) >= 0 && wParam == pmRemove && lParam != 0 {
				m := (*win.MSG)(unsafe.Pointer(lParam))
				if m.Message == win.WM_KEYDOWN && m.WParam == win.VK_RETURN && enterTarget.dlg != 0 &&
					win.GetAncestor(m.HWnd, win.GA_ROOT) == enterTarget.dlg {
					focus := win.GetFocus()
					for _, b := range enterTarget.buttons {
						if b.Handle() == focus && b.Enabled() && b.Visible() {
							win.PostMessage(focus, win.BM_CLICK, 0, 0)
							m.Message = wmNull // the dialog manager must not see this Enter
							break
						}
					}
				}
			}
			r, _, _ := procCallNextHookEx.Call(0, code, wParam, lParam)
			return r
		})
	})

	enterTarget.dlg = dlg
	enterTarget.buttons = buttons
	h, _, _ := procSetWindowsHookEx.Call(whGetMessage, enterHookProc, 0, uintptr(win.GetCurrentThreadId()))
	return func() {
		enterTarget.dlg = 0
		enterTarget.buttons = nil
		if h != 0 {
			procUnhookWindowsHookEx.Call(h)
		}
	}
}

// centerOnActiveMonitor centers hwnd in the work area of the monitor where the user is
// working: the one of the window that has the focus (ref), or of the mouse pointer.
func centerOnActiveMonitor(hwnd, ref win.HWND) {
	var mon win.HMONITOR
	if ref != 0 && ref != hwnd {
		mon = win.MonitorFromWindow(ref, win.MONITOR_DEFAULTTONEAREST)
	}
	if mon == 0 {
		var pt win.POINT
		win.GetCursorPos(&pt)
		packed := uint64(uint32(pt.X)) | uint64(uint32(pt.Y))<<32
		m, _, _ := procMonitorFromPoint.Call(uintptr(packed), win.MONITOR_DEFAULTTONEAREST)
		mon = win.HMONITOR(m)
	}
	var mi win.MONITORINFO
	mi.CbSize = uint32(unsafe.Sizeof(mi))
	if mon == 0 || !win.GetMonitorInfo(mon, &mi) {
		return
	}
	var r win.RECT
	if !win.GetWindowRect(hwnd, &r) {
		return
	}
	w, h := r.Right-r.Left, r.Bottom-r.Top
	x := mi.RcWork.Left + (mi.RcWork.Right-mi.RcWork.Left-w)/2
	y := mi.RcWork.Top + (mi.RcWork.Bottom-mi.RcWork.Top-h)/2
	win.SetWindowPos(hwnd, 0, x, y, 0, 0, win.SWP_NOSIZE|win.SWP_NOZORDER|win.SWP_NOACTIVATE)
}

// keyNameFontSize makes the key name as large as the window allows: short names are huge,
// long ones are scaled down.
func keyNameFontSize(name string) int {
	switch n := len([]rune(name)); {
	case n <= 14:
		return 30
	case n <= 22:
		return 22
	case n <= 34:
		return 16
	default:
		return 12
	}
}
