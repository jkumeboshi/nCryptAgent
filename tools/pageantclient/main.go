// pageantclient is a small test tool: it talks to Pageant (nCryptAgent) like PuTTY does,
// lists the keys and asks for a signature. It exits with 0 if the signature was made.
//
//	pageantclient            list keys and sign with the first one
//	pageantclient -key name  sign with the key whose comment is name
package main

import (
	"bytes"
	"flag"
	"fmt"
	"io"
	"os"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

var (
	user32      = syscall.NewLazyDLL("user32.dll")
	kernel32    = syscall.NewLazyDLL("kernel32.dll")
	findWindow  = user32.NewProc("FindWindowW")
	sendMessage = user32.NewProc("SendMessageW")
	createMap   = kernel32.NewProc("CreateFileMappingW")
	mapView     = kernel32.NewProc("MapViewOfFile")
	unmapView   = kernel32.NewProc("UnmapViewOfFile")
	closeHandle = kernel32.NewProc("CloseHandle")
	getThreadID = kernel32.NewProc("GetCurrentThreadId")
)

const (
	wmCopyData      = 0x004A
	agentCopyDataID = 0x804e50ba
	maxMsg          = 8192
)

type copyData struct {
	dwData uintptr
	cbData uint32
	lpData uintptr
}

// pageantConn adapts one request/response round trip to an io.ReadWriter.
type pageantConn struct{ resp bytes.Buffer }

func (c *pageantConn) Write(p []byte) (int, error) {
	if len(p) > maxMsg {
		return 0, fmt.Errorf("request too long")
	}
	// Same name as PuTTY: "PageantRequest" + id of the calling thread.
	tid, _, _ := getThreadID.Call()
	mapName := fmt.Sprintf("PageantRequest%08x", uint32(tid))
	nm, _ := syscall.BytePtrFromString(mapName)

	hwnd, _, _ := findWindow.Call(uintptr(unsafe.Pointer(utf16("Pageant"))), uintptr(unsafe.Pointer(utf16("Pageant"))))
	if hwnd == 0 {
		return 0, fmt.Errorf("Pageant window not found (is nCryptAgent running with Pageant enabled?)")
	}
	h, _, err := createMap.Call(^uintptr(0), 0, 4 /*PAGE_READWRITE*/, 0, maxMsg, uintptr(unsafe.Pointer(utf16(mapName))))
	if h == 0 {
		return 0, err
	}
	defer closeHandle.Call(h)
	v, _, err := mapView.Call(h, 2 /*FILE_MAP_WRITE*/, 0, 0, 0)
	if v == 0 {
		return 0, err
	}
	defer unmapView.Call(v)
	mem := (*[maxMsg]byte)(unsafe.Pointer(v))
	copy(mem[:], p)

	cds := copyData{dwData: agentCopyDataID, cbData: uint32(len(mapName) + 1), lpData: uintptr(unsafe.Pointer(nm))}
	r, _, _ := sendMessage.Call(hwnd, wmCopyData, 0, uintptr(unsafe.Pointer(&cds)))
	if r == 0 {
		return 0, fmt.Errorf("agent refused operation")
	}
	n := int(mem[0])<<24 | int(mem[1])<<16 | int(mem[2])<<8 | int(mem[3])
	if n+4 > maxMsg {
		return 0, fmt.Errorf("bad response length")
	}
	c.resp.Reset()
	c.resp.Write(mem[:n+4])
	return len(p), nil
}

func (c *pageantConn) Read(p []byte) (int, error) {
	if c.resp.Len() == 0 {
		return 0, io.EOF
	}
	return c.resp.Read(p)
}

func utf16(s string) *uint16 { p, _ := syscall.UTF16PtrFromString(s); return p }

func main() {
	keyName := flag.String("key", "", "comment (name) of the key to sign with; default: first key")
	flag.Parse()

	client := agent.NewClient(&pageantConn{})
	keys, err := client.List()
	if err != nil {
		fmt.Fprintln(os.Stderr, "list:", err)
		os.Exit(2)
	}
	var key *agent.Key
	for _, k := range keys {
		fmt.Printf("key: %s %s %s\n", k.Comment, k.Type(), ssh.FingerprintSHA256(k))
		if key == nil && (*keyName == "" || k.Comment == *keyName) {
			key = k
		}
	}
	if key == nil {
		fmt.Fprintln(os.Stderr, "no matching key")
		os.Exit(2)
	}

	start := time.Now()
	sig, err := client.Sign(key, []byte("pageantclient test"))
	el := time.Since(start).Round(time.Millisecond)
	if err != nil {
		fmt.Printf("SIGN FAILED after %s: %v\n", el, err)
		os.Exit(1)
	}
	if err := key.Verify([]byte("pageantclient test"), sig); err != nil {
		fmt.Printf("SIGNATURE INVALID: %v\n", err)
		os.Exit(3)
	}
	fmt.Printf("SIGN OK after %s (signature verified)\n", el)
}
