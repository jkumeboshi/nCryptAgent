# Changes to nCryptAgent: confirmation on every signature

Fork of https://github.com/unreality/nCryptAgent (Apache-2.0, license unchanged). Branch `confirm-on-sign`.

## What changes

Every key now has a **usage mode**:

| Mode | Behaviour |
|---|---|
| **Free** (`free`) | Signs without asking. This is what already happens today for keys created without a PIN. |
| **Confirm** (`confirm`) | Every signature request opens a window with **Allow once**, **Allow for N s** (only if the key has a validity) and **Deny**. |
| **PIN** (`pin`) | The previous behaviour (PIN of the key, with the `pinTimeout` cache). |

Existing keys **do not change**: without the `mode` field, a key without a PIN is free and a key with a PIN uses the PIN.

### Confirmation window
- Opens centered on the monitor where you are working, always on top (topmost); shows the key, SHA256 fingerprint, time, source (Pageant, ...) and client program (name and PID).
- **Allow once** applies to this request only. **Allow for N s** allows it and starts the validity period (N = the validity set on the key); it is shown only if the validity is > 0.
- **Keyboard**: Enter presses the button that has the focus (Space too); Tab / Shift+Tab move the focus. The focus starts on **Deny**, so Enter denies; if you enable the "Enter allows once" option in the Config tab (default off) it starts on **Allow once** instead. If the focus is on the fingerprint field, Enter presses the default button (Deny, or Allow once with the option). **Esc** and the X always deny. The allow buttons become active after half a second, so a stray click or key press cannot allow anything; the focus moves to Allow once only after that.
- **Shortcuts** (Alt, so they cannot be pressed by accident): **Alt+O** allow once, **Alt+F** allow for N s, **Alt+D** deny.
- Countdown: when the **request timeout** expires the window closes and the signature is denied.
- One window at a time: queued requests wait for their turn.
- If the window cannot be opened, the signature is denied (there is no implicit allow).
- After a denial or a timeout the client sees "agent refused operation" and **no** signature is produced.

### Validity of a confirmation
- It starts only with "Allow for N s", from the moment of the confirmation, and lasts a **fixed** time: use does not renew it. "Allow once" leaves no validity.
- **Manual revoke**: "Revoke now" button on the key page, or "Revoke all confirmations" in the tray icon menu.
- Visible: in the list (🔒 confirmation required, 🔓 with the time left), on the key page ("Allowed for another 0:18") and in the tray icon tooltip.
- Default 0 = ask on every signature. Maximum 3600 s. A long validity means that, for that time, whoever controls the server can use the key without further prompts: for `sudo` a short value is better.

## Config tab
Redesigned: sections (General, Confirmation, Connections, Setup scripts) with short hints, a Copy button for the setup scripts, and a Save bar that is always visible at the bottom. Save and Revert are enabled only when something changed ("Unsaved changes" / "Saved"); invalid numbers are rejected with a message. Leaving the tab with unsaved changes asks Save / Discard / Cancel (Cancel returns to Config).

## Main window position
The main window opens centered on the monitor of the mouse pointer the first time, then remembers its last position and size (`window.json` next to `config.json`). If that place is no longer on a monitor, it is centered again. Whenever the window is shown, it is moved fully inside the screen if it was left partly outside.

## Single instance
Only one instance runs. Starting the program again does nothing except showing the window of the running one.

## How to enable
Key page → **Usage** row → "Confirm on every use", then **Validity** in seconds (0 = on every signature) → **Save**.
The **request timeout** (set once, 1-600 s, default 30) and the **Enter allows once** option are in the **Config** tab.

## JSON fields (`%AppData%\nCryptAgent\config.json`)
Per key:
- `mode`: `"free"`, `"confirm"` or `"pin"`. Missing = as before. **An unknown value counts as `confirm`** (it fails closed, not open).
- `confirmValidity`: seconds a confirmation stays valid after "Allow for N s" (missing/0 = on every signature).

Global:
- `confirmRequestTimeout`: seconds before the automatic denial (missing/0 = 30).
- `confirmEnterAllows`: `true` = Enter allows once in the confirmation window (missing = Enter denies).

Confirm mode is meant for keys created **without a PIN** as an alternative to the PIN, or together with the PIN ("Confirm + PIN") on keys that have one.

## Build
`go build -ldflags "-H=windowsgui" -o build\nCryptAgent.exe .` (Go >= 1.18). Icon and manifest need a `.syso` file:
`go-winres make --in resources\winres.json --arch amd64 --out rsrc` (alternative to the `windres` call in `build.bat`). `go.sum` generated with `go mod tidy`.

Test tool: `go build -o build\pageantclient.exe .\tools\pageantclient` (lists the keys and asks for a signature through Pageant, as PuTTY does).

## Known limits
- **Pageant is synchronous**: while the window is open, the client (PuTTY/plink) is blocked waiting, up to the request timeout.
- **Client program**: for Pageant the PID is derived from the request (sender window, or the thread id in the name of PuTTY's shared memory). The client chooses it, so it is **indicative only**. For named pipe, WSL and Cygwin only the source is shown, not the program.
- **No information about the destination server**: PuTTY does not send `session-bind@openssh.com`, so the window cannot tell a login from a `sudo`. Not implemented.
- **A program running as the same user can press "Allow"** (for example by sending messages to the window): the confirmation protects against remote forwarded requests, not against code already running on the PC.
- The validity is not revoked automatically when the PC is locked.
- **PIN prompt (known issue "sometimes pops up behind other windows")**: the window that hosts it is now brought to the front with the same routine as the confirmation window, on the UI thread (before, it used the thread of the listener goroutine, which can change), made topmost during the prompt, and the focus then goes back to the previous window. Only the window path was verified (with a key without a PIN); the real PIN prompt was not tried. For the confirmation window the problem could not be reproduced (a maximized topmost Notepad included); the routine retries and has fallbacks if Windows refuses the first attempt.
- A window in a higher band (for example Task Manager set to "always on top", or an exclusive full-screen app) can still stay above.
- The "denied / expired" notifications go through the "Show Notifications" setting (off by default on new installs). An allowed signature uses the existing message.
