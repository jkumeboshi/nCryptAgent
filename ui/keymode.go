// Modifications Copyright 2026: usage mode / confirmation controls of a key.

package ui

import (
	"fmt"
	"strconv"
	"time"

	"github.com/lxn/walk"
	"github.com/lxn/win"

	"ncryptagent/keyman"
)

const maxConfirmValidity = 3600 // seconds

// widgetPair is a line of two widgets (label, control) in the key info grid.
type widgetPair struct{ left, right walk.Widget }

func (p *widgetPair) widgets() (walk.Widget, walk.Widget) { return p.left, p.right }

// keyModeView holds the controls to choose how a key is used (free / confirm / PIN), the
// validity of a confirmation and the manual revocation of that validity.
type keyModeView struct {
	km  *keyman.KeyManager
	key *keyman.Key

	modes []string // mode of each combo item

	combo      *walk.ComboBox
	validity   *walk.LineEdit
	saveButton *walk.PushButton

	status       *walk.LineEdit
	revokeButton *walk.PushButton
}

func newKeyModeView(parent walk.Container, km *keyman.KeyManager, disposables *walk.Disposables) ([]widgetLine2, error) {
	var err error
	v := &keyModeView{km: km}

	// Line 1: mode, validity, save.
	label1, err := walk.NewTextLabel(parent)
	if err != nil {
		return nil, err
	}
	disposables.Add(label1)
	label1.SetText("Utilizzo:")
	label1.SetTextAlignment(walk.AlignHFarVNear)
	label1.SetToolTipText("Come viene usata la chiave quando un programma chiede una firma.")

	row1, err := walk.NewComposite(parent)
	if err != nil {
		return nil, err
	}
	disposables.Add(row1)
	l1 := walk.NewHBoxLayout()
	l1.SetMargins(walk.Margins{})
	row1.SetLayout(l1)

	if v.combo, err = walk.NewComboBox(row1); err != nil {
		return nil, err
	}
	v.combo.SetMinMaxSize(walk.Size{Width: 150}, walk.Size{Width: 150})
	validityLabel, err := walk.NewTextLabel(row1)
	if err != nil {
		return nil, err
	}
	validityLabel.SetText("Validità:")
	validityLabel.SetToolTipText(fmt.Sprintf("Secondi in cui una conferma resta valida senza richiedere altre conferme (0 = chiedi a ogni firma, massimo %d). Parte dalla conferma e non si rinnova con l'uso.", maxConfirmValidity))
	if v.validity, err = walk.NewLineEdit(row1); err != nil {
		return nil, err
	}
	v.validity.SetMinMaxSize(walk.Size{Width: 40}, walk.Size{Width: 40})
	if v.saveButton, err = walk.NewPushButton(row1); err != nil {
		return nil, err
	}
	v.saveButton.SetText("Salva")
	v.saveButton.SetMinMaxSize(walk.Size{Width: 55}, walk.Size{Width: 55})
	walk.NewHSpacer(row1)

	// Line 2: status and revoke.
	label2, err := walk.NewTextLabel(parent)
	if err != nil {
		return nil, err
	}
	disposables.Add(label2)
	label2.SetText("Conferma:")
	label2.SetTextAlignment(walk.AlignHFarVNear)

	row2, err := walk.NewComposite(parent)
	if err != nil {
		return nil, err
	}
	disposables.Add(row2)
	l2 := walk.NewHBoxLayout()
	l2.SetMargins(walk.Margins{})
	row2.SetLayout(l2)

	if v.status, err = walk.NewLineEdit(row2); err != nil {
		return nil, err
	}
	win.SetWindowLong(v.status.Handle(), win.GWL_EXSTYLE, win.GetWindowLong(v.status.Handle(), win.GWL_EXSTYLE)&^win.WS_EX_CLIENTEDGE)
	v.status.SetMinMaxSize(walk.Size{Width: 140}, walk.Size{Width: 140})
	v.status.SetReadOnly(true)
	v.status.SetBackground(walk.NullBrush())
	v.status.FocusedChanged().Attach(func() { v.status.SetTextSelection(0, 0) })
	if v.revokeButton, err = walk.NewPushButton(row2); err != nil {
		return nil, err
	}
	v.revokeButton.SetText("Revoca ora")
	v.revokeButton.SetMinMaxSize(walk.Size{Width: 80}, walk.Size{Width: 80})
	v.revokeButton.SetToolTipText("Annulla subito la conferma ancora valida: il prossimo uso chiederà di nuovo.")

	v.combo.CurrentIndexChanged().Attach(v.onModeChanged)
	v.saveButton.Clicked().Attach(v.onSave)
	v.revokeButton.Clicked().Attach(v.onRevoke)

	currentModeView = v
	return []widgetLine2{{label1, row1}, {label2, row2}}, nil
}

// widgetLine2 is a (label, control) pair.
type widgetLine2 struct{ left, right walk.Widget }

func (w widgetLine2) line() widgetsLine { return &widgetPair{w.left, w.right} }

// currentModeView is the single instance of the view (there is one key view in the UI).
var currentModeView *keyModeView

func (v *keyModeView) apply(k *keyman.Key) {
	v.key = k
	var items []string
	v.modes = v.modes[:0]
	if k.NoPinKey() {
		items = []string{"Libero (nessuna richiesta)", "Conferma a ogni uso"}
		v.modes = append(v.modes, keyman.ModeFree, keyman.ModeConfirm)
	} else {
		items = []string{"PIN / token (come prima)", "Conferma + PIN"}
		v.modes = append(v.modes, keyman.ModePin, keyman.ModeConfirm)
	}
	v.combo.SetModel(items)
	for i, m := range v.modes {
		if m == k.Mode() {
			v.combo.SetCurrentIndex(i)
		}
	}
	v.validity.SetText(strconv.Itoa(k.ConfirmValiditySeconds()))
	v.onModeChanged()
	v.refresh()
}

func (v *keyModeView) selectedMode() string {
	i := v.combo.CurrentIndex()
	if i < 0 || i >= len(v.modes) {
		return ""
	}
	return v.modes[i]
}

func (v *keyModeView) onModeChanged() {
	confirm := v.selectedMode() == keyman.ModeConfirm
	v.validity.SetEnabled(confirm)
}

func (v *keyModeView) onSave() {
	if v.key == nil {
		return
	}
	validity := 0
	if v.selectedMode() == keyman.ModeConfirm {
		n, err := strconv.Atoi(v.validity.Text())
		if err != nil || n < 0 || n > maxConfirmValidity {
			showError(fmt.Errorf("Validità non valida \"%s\": inserisci un numero di secondi da 0 a %d", v.validity.Text(), maxConfirmValidity), v.combo.Form())
			return
		}
		validity = n
	}
	if err := v.key.SetMode(v.selectedMode(), validity); err != nil {
		showError(err, v.combo.Form())
		return
	}
	if err := v.km.SaveConfig(); err != nil {
		showError(err, v.combo.Form())
		return
	}
	v.refresh()
	if kp := currentKeysPage; kp != nil {
		kp.listView.refreshLabels()
	}
}

func (v *keyModeView) onRevoke() {
	if v.key == nil {
		return
	}
	v.km.RevokeConfirmation(v.key)
	v.refresh()
	if kp := currentKeysPage; kp != nil {
		kp.listView.refreshLabels()
	}
}

// refresh updates the status line and the revoke button; called every second.
func (v *keyModeView) refresh() {
	if v.key == nil {
		return
	}
	var text string
	revoke := false
	switch {
	case v.key.Mode() != keyman.ModeConfirm:
		text = "Nessuna conferma richiesta"
	case v.key.ConfirmRemaining() > 0:
		text = fmt.Sprintf("Consentita ancora %s", formatRemaining(v.key.ConfirmRemaining()))
		revoke = true
	case v.key.ConfirmValiditySeconds() == 0:
		text = "Chiede conferma a ogni firma"
	default:
		text = "Nessuna conferma attiva"
	}
	if v.status.Text() != text {
		v.status.SetText(text)
	}
	if v.revokeButton.Enabled() != revoke {
		v.revokeButton.SetEnabled(revoke)
	}
}

func formatRemaining(d time.Duration) string {
	s := int((d + time.Second - 1) / time.Second)
	if s >= 60 {
		return fmt.Sprintf("%d:%02d", s/60, s%60)
	}
	return fmt.Sprintf("%d s", s)
}

// keyListLabel is the text of a key in the list: 🔒 confirmation required, 🔓 confirmation
// currently valid (with the time left).
func keyListLabel(k *keyman.Key) string {
	if k.Mode() != keyman.ModeConfirm {
		return k.Name
	}
	if rem := k.ConfirmRemaining(); rem > 0 {
		return fmt.Sprintf("\U0001F513 %s (%s)", k.Name, formatRemaining(rem))
	}
	return "\U0001F512 " + k.Name
}
