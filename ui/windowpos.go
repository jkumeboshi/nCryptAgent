// Modifications Copyright 2026: remember the position and size of the main window.

package ui

import (
	"encoding/json"
	"os"
	"path/filepath"
	"unsafe"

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
			// the title bar must still be reachable on some monitor
			if pointOnMonitor(p.X+p.W/2, p.Y+15) || pointOnMonitor(p.X+20, p.Y+15) || pointOnMonitor(p.X+p.W-20, p.Y+15) {
				win.SetWindowPos(hwnd, 0, p.X, p.Y, p.W, p.H, win.SWP_NOZORDER|win.SWP_NOACTIVATE)
				ensureVisible(hwnd)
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

// ensureVisible moves (and if needed shrinks) the window so that it lies completely inside
// the work area of the monitor it is mostly on. Called when the window is shown, so that a
// window left at the edge of the screen comes back fully visible.
func ensureVisible(hwnd win.HWND) {
	if hwnd == 0 || win.IsIconic(hwnd) || win.IsZoomed(hwnd) {
		return
	}
	mon := win.MonitorFromWindow(hwnd, win.MONITOR_DEFAULTTONEAREST)
	var mi win.MONITORINFO
	mi.CbSize = uint32(unsafe.Sizeof(mi))
	var r win.RECT
	if mon == 0 || !win.GetMonitorInfo(mon, &mi) || !win.GetWindowRect(hwnd, &r) {
		return
	}
	wa := mi.RcWork
	w, h := r.Right-r.Left, r.Bottom-r.Top
	if w > wa.Right-wa.Left {
		w = wa.Right - wa.Left
	}
	if h > wa.Bottom-wa.Top {
		h = wa.Bottom - wa.Top
	}
	x, y := r.Left, r.Top
	if x < wa.Left {
		x = wa.Left
	}
	if y < wa.Top {
		y = wa.Top
	}
	if x+w > wa.Right {
		x = wa.Right - w
	}
	if y+h > wa.Bottom {
		y = wa.Bottom - h
	}
	if x == r.Left && y == r.Top && w == r.Right-r.Left && h == r.Bottom-r.Top {
		return
	}
	win.SetWindowPos(hwnd, 0, x, y, w, h, win.SWP_NOZORDER|win.SWP_NOACTIVATE)
	saveWindowPos(hwnd)
}
