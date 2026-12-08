// Modifications Copyright 2026: only one instance of the program can run.

package ui

import (
	"time"

	"github.com/lxn/win"
	"golang.org/x/sys/windows"
)

const singleInstanceMutex = "nCryptAgent-single-instance" // per-session by default

var instanceMutex windows.Handle // held until the process ends

// ensureSingleInstance returns true if this is the only instance. Otherwise it asks the
// running instance to show its window and returns false (the caller must exit).
func ensureSingleInstance() bool {
	name, err := windows.UTF16PtrFromString(singleInstanceMutex)
	if err != nil {
		return true
	}
	h, err := windows.CreateMutex(nil, false, name)
	if err == nil {
		instanceMutex = h
		return true
	}
	if err != windows.ERROR_ALREADY_EXISTS {
		return true // cannot tell: better two instances than none
	}
	if h != 0 {
		windows.CloseHandle(h)
	}

	// The first instance may still be starting: wait a little for its window.
	class, _ := windows.UTF16PtrFromString(manageWindowWindowClass)
	for i := 0; i < 30; i++ {
		if hwnd := win.FindWindow(class, nil); hwnd != 0 {
			var pid uint32
			win.GetWindowThreadProcessId(hwnd, &pid)
			allowSetForeground(pid) // we were just started by the user: pass the right on
			win.PostMessage(hwnd, raiseMsg, 0, 0)
			return false
		}
		time.Sleep(100 * time.Millisecond)
	}
	return false
}

func allowSetForeground(pid uint32) {
	procAllowSetForeground.Call(uintptr(pid))
}
