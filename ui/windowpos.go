// Modifications Copyright 2026: remember the position and size of the main window.

package ui

import (
	"encoding/json"
	"os"
	"path/filepath"

	"github.com/lxn/win"
)

type windowPos struct {
	X, Y, W, H int32
}

func windowPosPath() string {
	dir, err := os.UserConfigDir()
	if err != nil {
		return ""
	}
	return filepath.Join(dir, "nCryptAgent", "window.json")
}

// restoreWindowPos puts the window where it was last left, if that place is still on a
// monitor; otherwise it centers it on the monitor where the mouse pointer is.
func restoreWindowPos(hwnd win.HWND) {
	if path := windowPosPath(); path != "" {
		var p windowPos
		if data, err := os.ReadFile(path); err == nil && json.Unmarshal(data, &p) == nil && p.W >= 300 && p.H >= 200 {
			// the middle of the title bar must be visible on some monitor
			if pointOnMonitor(p.X+p.W/2, p.Y+15) {
				win.SetWindowPos(hwnd, 0, p.X, p.Y, p.W, p.H, win.SWP_NOZORDER|win.SWP_NOACTIVATE)
				return
			}
		}
	}
	centerOnActiveMonitor(hwnd, 0)
}

func pointOnMonitor(x, y int32) bool {
	packed := uint64(uint32(x)) | uint64(uint32(y))<<32
	m, _, _ := procMonitorFromPoint.Call(uintptr(packed), win.MONITOR_DEFAULTTONULL)
	return m != 0
}

// saveWindowPos stores the current position and size (not while minimized or maximized).
func saveWindowPos(hwnd win.HWND) {
	path := windowPosPath()
	if path == "" || win.IsIconic(hwnd) || win.IsZoomed(hwnd) {
		return
	}
	var r win.RECT
	if !win.GetWindowRect(hwnd, &r) {
		return
	}
	data, err := json.Marshal(windowPos{r.Left, r.Top, r.Right - r.Left, r.Bottom - r.Top})
	if err != nil {
		return
	}
	os.WriteFile(path, data, 0600)
}
