// Modifications Copyright 2026: Config tab redesigned (sections, always visible Save bar).

package ui

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/lxn/walk"
	. "github.com/lxn/walk/declarative"

	"ncryptagent/keyman"
	"ncryptagent/keyman/listeners"
)

var (
	hintColor = walk.RGB(100, 100, 100)
	warnColor = walk.RGB(176, 96, 0)
	okColor   = walk.RGB(16, 124, 16)
	crlf      = "\r\n"
	monoFont  = Font{Family: "Consolas", PointSize: 9}
	hintFont  = Font{Family: "Segoe UI", PointSize: 8}
)

// ConfPage is the Config tab: global settings and the listeners, with a Save bar that is
// always visible at the bottom.
type ConfPage struct {
	*walk.TabPage
	keyManager *keyman.KeyManager

	pinTimeout     *walk.LineEdit
	notifications  *walk.CheckBox
	confirmTimeout *walk.LineEdit
	enterAllows    *walk.CheckBox

	pageant, namedPipe, vsock, cygwin *walk.CheckBox
	vsockScript, cygwinScript         *walk.TextEdit

	status    *walk.Label
	saveBtn   *walk.PushButton
	revertBtn *walk.PushButton

	loading bool
	dirty   bool
}

func NewConfPage(keyManager *keyman.KeyManager) (*ConfPage, error) {
	cp := &ConfPage{keyManager: keyManager}

	var err error
	if cp.TabPage, err = walk.NewTabPage(); err != nil {
		return nil, err
	}
	cp.SetTitle("Config")
	layout := walk.NewVBoxLayout()
	layout.SetMargins(walk.Margins{})
	cp.SetLayout(layout)

	changed := cp.markDirty

	// One row of a settings section: a label on the left, the control on the right.
	section := func(title string, children ...Widget) Widget {
		return GroupBox{
			Title:    title,
			MinSize:  Size{Width: 600},
			Layout:   Grid{Columns: 2, Margins: Margins{Left: 12, Top: 10, Right: 12, Bottom: 10}, Spacing: 8},
			Children: append(children, HSpacer{ColumnSpan: 2}), // makes every section as wide as the page
		}
	}
	label := func(text string) Widget {
		return Label{Text: text, MinSize: Size{Width: 230}, Font: Font{Family: "Segoe UI", PointSize: 9}}
	}
	hint := func(text string) Widget {
		return Label{Text: text, TextColor: hintColor, Font: hintFont, ColumnSpan: 2, MinSize: Size{Width: 560}}
	}
	numEdit := func(of **walk.LineEdit, onChange func()) Widget {
		return Composite{
			Layout: HBox{MarginsZero: true},
			Children: []Widget{
				LineEdit{AssignTo: of, MinSize: Size{Width: 80}, MaxSize: Size{Width: 80}, OnTextChanged: onChange},
				HSpacer{},
			},
		}
	}
	copyBtn := func(of **walk.TextEdit) Widget {
		return PushButton{Text: "Copy", MaxSize: Size{Width: 70}, OnClicked: func() { walk.Clipboard().SetText((*of).Text()) }}
	}

	err = Composite{
		Layout: VBox{MarginsZero: true, Spacing: 0},
		Children: []Widget{
			ScrollView{
				HorizontalFixed: true,
				Layout:          VBox{Margins: Margins{Left: 8, Top: 8, Right: 8, Bottom: 8}, Spacing: 10},
				Children: []Widget{
					section("General",
						label("PIN cache duration (s):"),
						numEdit(&cp.pinTimeout, changed),
						hint("How long the PIN of a key is remembered after use. 0 = do not cache, -1 = until the program exits."),
						label("Notifications:"),
						CheckBox{AssignTo: &cp.notifications, Text: "Show a notification when a signature succeeds, fails or is denied", OnCheckedChanged: changed},
					),
					section("Confirmation",
						label("Request timeout (s):"),
						numEdit(&cp.confirmTimeout, changed),
						hint("The confirmation window closes by itself and the signature is denied after this time (1-600)."),
						label("Enter key:"),
						CheckBox{AssignTo: &cp.enterAllows, Text: "Enter allows the request once (default: Enter denies)", OnCheckedChanged: changed},
						hint("Esc always denies. Which keys need a confirmation is set on the page of each key."),
					),
					section("Connections",
						label("Pageant (PuTTY):"),
						CheckBox{AssignTo: &cp.pageant, Text: "Enabled", OnCheckedChanged: changed},
						label("Named pipe (OpenSSH for Windows):"),
						CheckBox{AssignTo: &cp.namedPipe, Text: "Enabled", OnCheckedChanged: changed},
						label("WSL2 (Hyper-V socket):"),
						CheckBox{AssignTo: &cp.vsock, Text: "Enabled", OnCheckedChanged: changed},
						label("Cygwin / Git for Windows / MSYS:"),
						CheckBox{AssignTo: &cp.cygwin, Text: "Enabled", OnCheckedChanged: changed},
						hint("Changes to the connections apply when you press Save."),
					),
					section("Setup scripts",
						label("WSL2 (needs socat >= 1.7.4):"),
						copyBtn(&cp.vsockScript),
						TextEdit{AssignTo: &cp.vsockScript, ReadOnly: true, VScroll: true, Font: monoFont, MinSize: Size{Height: 120}, ColumnSpan: 2},
						label("Cygwin / Git for Windows:"),
						copyBtn(&cp.cygwinScript),
						TextEdit{AssignTo: &cp.cygwinScript, ReadOnly: true, Font: monoFont, MinSize: Size{Height: 40}, MaxSize: Size{Height: 40}, ColumnSpan: 2},
						hint("Put the script in .bashrc, .profile or equivalent."),
					),
				},
			},
			// Save bar: outside the scrolling area, always visible.
			Composite{
				Layout: HBox{Margins: Margins{Left: 10, Top: 8, Right: 10, Bottom: 8}, Spacing: 8},
				Children: []Widget{
					Label{AssignTo: &cp.status, Text: "", Font: Font{Family: "Segoe UI", PointSize: 9}},
					HSpacer{},
					PushButton{AssignTo: &cp.revertBtn, Text: "Revert", MinSize: Size{Width: 90, Height: 28}, Enabled: false, OnClicked: func() { cp.load(true) }},
					PushButton{AssignTo: &cp.saveBtn, Text: "&Save", MinSize: Size{Width: 110, Height: 28}, Enabled: false, OnClicked: cp.save},
				},
			},
		},
	}.Create(NewBuilder(cp.TabPage))
	if err != nil {
		return nil, err
	}

	cp.VisibleChanged().Attach(func() {
		if cp.Visible() && !cp.dirty {
			cp.load(false)
		}
	})
	cp.load(false)

	return cp, nil
}

// askLeave is called when the user leaves the tab with unsaved changes. It returns true if
// leaving is allowed (changes saved or discarded), false if the user cancelled.
func (cp *ConfPage) askLeave() bool {
	switch walk.MsgBox(cp.Form(), "nCryptAgent - Unsaved changes",
		"The Config tab has unsaved changes."+crlf+crlf+"Yes = save them"+crlf+"No = discard them (revert)"+crlf+"Cancel = go back to Config",
		walk.MsgBoxYesNoCancel|walk.MsgBoxIconQuestion) {
	case walk.DlgCmdYes:
		cp.save()
		return !cp.dirty // an invalid value keeps us here
	case walk.DlgCmdNo:
		cp.load(true)
		return true
	}
	return false
}

func (cp *ConfPage) markDirty() {
	if cp.loading || cp.saveBtn == nil {
		return
	}
	cp.setDirty(true)
}

func (cp *ConfPage) setDirty(d bool) {
	cp.dirty = d
	cp.saveBtn.SetEnabled(d)
	cp.revertBtn.SetEnabled(d)
	if d {
		cp.status.SetTextColor(warnColor)
		cp.status.SetText("Unsaved changes")
	} else {
		cp.status.SetText("")
	}
}

// load shows the current settings. With force it also discards unsaved edits.
func (cp *ConfPage) load(force bool) {
	if cp.dirty && !force {
		return
	}
	cp.loading = true
	defer func() { cp.loading = false }()

	km := cp.keyManager
	cp.pinTimeout.SetText(strconv.Itoa(km.GetPinTimeout()))
	cp.notifications.SetChecked(km.GetNotificationsEnabled())
	cp.confirmTimeout.SetText(strconv.Itoa(km.ConfirmRequestTimeout()))
	cp.enterAllows.SetChecked(km.ConfirmEnterAllows())

	cp.pageant.SetChecked(km.GetListenerEnabled(listeners.TYPE_PAGEANT))
	cp.namedPipe.SetChecked(km.GetListenerEnabled(listeners.TYPE_NAMED_PIPE))
	cp.vsock.SetChecked(km.GetListenerEnabled(listeners.TYPE_VSOCK))
	cp.cygwin.SetChecked(km.GetListenerEnabled(listeners.TYPE_CYGWIN))

	cp.vsockScript.SetText(strings.Join([]string{
		"export SSH_AUTH_SOCK=/tmp/ssh-agent-hv.sock",
		"ss -lnx | grep -q $SSH_AUTH_SOCK",
		"if [ $? -ne 0 ]; then",
		"  rm -f $SSH_AUTH_SOCK",
		fmt.Sprintf("  (setsid -f nohup socat UNIX-LISTEN:$SSH_AUTH_SOCK,fork VSOCK-CONNECT:2:0x%x >/dev/null 2>&1)", listeners.VSockServicePort),
		"fi",
	}, crlf))
	cp.cygwinScript.SetText(fmt.Sprintf("export SSH_AUTH_SOCK=\"%s\"", km.CygwinSocketLocation()))

	cp.setDirty(false)
}

func (cp *ConfPage) save() {
	pin, err := strconv.Atoi(strings.TrimSpace(cp.pinTimeout.Text()))
	if err != nil {
		showError(fmt.Errorf("Invalid PIN cache duration '%s': enter a number of seconds (0 = no cache, -1 = indefinite)", cp.pinTimeout.Text()), cp.Form())
		return
	}
	timeout, err := strconv.Atoi(strings.TrimSpace(cp.confirmTimeout.Text()))
	if err != nil || timeout < 1 || timeout > keyman.MaxConfirmRequestTimeout {
		showError(fmt.Errorf("Invalid confirmation request timeout '%s': enter 1 to %d seconds", cp.confirmTimeout.Text(), keyman.MaxConfirmRequestTimeout), cp.Form())
		return
	}

	km := cp.keyManager
	km.SetPinTimeout(pin)
	km.SetNotificationsEnabled(cp.notifications.Checked())
	km.SetConfirmRequestTimeout(timeout)
	km.SetConfirmEnterAllows(cp.enterAllows.Checked())
	km.EnableListener(listeners.TYPE_PAGEANT, cp.pageant.Checked())
	km.EnableListener(listeners.TYPE_NAMED_PIPE, cp.namedPipe.Checked())
	km.EnableListener(listeners.TYPE_VSOCK, cp.vsock.Checked())
	km.EnableListener(listeners.TYPE_CYGWIN, cp.cygwin.Checked())

	if err := km.SaveConfig(); err != nil {
		showError(err, cp.Form())
		return
	}

	cp.load(true) // show what is really in effect (a listener may fail to start)
	cp.status.SetTextColor(okColor)
	cp.status.SetText("Saved")
}
