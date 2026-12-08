// Modifications Copyright 2026: import of PuTTY private keys (.ppk).

package ui

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/lxn/walk"
	. "github.com/lxn/walk/declarative"

	"ncryptagent/keyman"
	"ncryptagent/ncrypt"
	"ncryptagent/ppk"
)

const softwareProvider = "Microsoft Software Key Storage Provider"

type ppkImportRequest struct {
	Path       string
	Name       string
	Passphrase string
}

// runImportPPKDialog asks for the file, the name and the passphrase.
func runImportPPKDialog(owner walk.Form, km *keyman.KeyManager) *ppkImportRequest {
	var dlg *walk.Dialog
	var pathEdit, nameEdit, passEdit *walk.LineEdit
	var info *walk.Label
	var okBtn *walk.PushButton
	req := &ppkImportRequest{}

	inspect := func() {
		data, err := os.ReadFile(pathEdit.Text())
		if err != nil {
			info.SetText("")
			okBtn.SetEnabled(false)
			return
		}
		alg, comment, enc, err := ppk.Header(data)
		if err != nil {
			info.SetTextColor(warnColor)
			info.SetText(err.Error())
			okBtn.SetEnabled(false)
			return
		}
		text := "Type: " + alg
		if enc {
			text += " - encrypted, passphrase needed"
		}
		if comment != "" {
			text += " - " + comment
		}
		info.SetTextColor(hintColor)
		info.SetText(text)
		passEdit.SetEnabled(enc)
		if nameEdit.Text() == "" {
			nameEdit.SetText(strings.TrimSuffix(filepath.Base(pathEdit.Text()), filepath.Ext(pathEdit.Text())))
		}
		okBtn.SetEnabled(true)
	}

	res, err := Dialog{
		AssignTo:      &dlg,
		Title:         "Import PuTTY key (.ppk)",
		Icon:          appIcon(),
		DefaultButton: &okBtn,
		MinSize:       Size{Width: 520},
		Layout:        Grid{Columns: 3, Margins: Margins{Left: 12, Top: 12, Right: 12, Bottom: 12}, Spacing: 8},
		Children: []Widget{
			Label{Text: "File:"},
			LineEdit{AssignTo: &pathEdit, OnTextChanged: inspect},
			PushButton{Text: "Browse…", OnClicked: func() {
				fd := walk.FileDialog{Title: "Select a PuTTY private key", Filter: "PuTTY keys (*.ppk)|*.ppk|All files (*.*)|*.*"}
				if ok, _ := fd.ShowOpen(dlg); ok {
					pathEdit.SetText(fd.FilePath)
				}
			}},
			Label{Text: "Name:"},
			LineEdit{AssignTo: &nameEdit, ColumnSpan: 2},
			Label{Text: "Passphrase:"},
			LineEdit{AssignTo: &passEdit, PasswordMode: true, Enabled: false, ColumnSpan: 2},
			Label{AssignTo: &info, ColumnSpan: 3, Font: hintFont, MinSize: Size{Width: 480}},
			Label{ColumnSpan: 3, TextColor: hintColor, Font: hintFont, MinSize: Size{Width: 480},
				Text: "The key is stored in the TPM and cannot be exported from it afterwards. The .ppk file is not modified or deleted: remove it yourself once you are sure the new key works."},
			Composite{
				ColumnSpan: 3,
				Layout:     HBox{MarginsZero: true},
				Children: []Widget{
					HSpacer{},
					PushButton{AssignTo: &okBtn, Text: "Import", Enabled: false, MinSize: Size{Width: 100}, OnClicked: func() {
						req.Path, req.Name, req.Passphrase = pathEdit.Text(), strings.TrimSpace(nameEdit.Text()), passEdit.Text()
						if req.Name == "" {
							walk.MsgBox(dlg, "Import PuTTY key", "Enter a name for the key.", walk.MsgBoxIconWarning)
							return
						}
						if _, exists := km.Keys[req.Name]; exists {
							walk.MsgBox(dlg, "Import PuTTY key", fmt.Sprintf("A key named %q already exists.", req.Name), walk.MsgBoxIconWarning)
							return
						}
						dlg.Accept()
					}},
					PushButton{Text: "Cancel", MinSize: Size{Width: 100}, OnClicked: func() { dlg.Cancel() }},
				},
			},
		},
	}.Run(owner)
	if err != nil || res != walk.DlgCmdOK {
		return nil
	}
	return req
}

// importPPK runs the whole import: dialog, parsing, TPM import, and an explicit fallback to a
// software key if the TPM refuses it.
func importPPK(owner walk.Form, km *keyman.KeyManager) bool {
	req := runImportPPKDialog(owner, km)
	if req == nil {
		return false
	}
	data, err := os.ReadFile(req.Path)
	if err != nil {
		showError(err, owner)
		return false
	}
	key, err := ppk.Parse(data, req.Passphrase)
	if err == ppk.ErrPassphrase {
		walk.MsgBox(owner, "Import PuTTY key", "Wrong passphrase.", walk.MsgBoxIconWarning)
		return false
	}
	if err != nil {
		showError(err, owner)
		return false
	}

	_, err = km.ImportPrivateKey(req.Name, ncrypt.ProviderMSPlatform, key.Private)
	where := "in the TPM"
	if err != nil {
		answer := walk.MsgBox(owner, "Import PuTTY key",
			"The TPM did not accept this key:"+crlf+err.Error()+crlf+crlf+
				"Import it as a SOFTWARE key instead?"+crlf+
				"A software key is stored on disk, protected only by your Windows account, and is NOT protected by the TPM.",
			walk.MsgBoxYesNo|walk.MsgBoxIconWarning|walk.MsgBoxDefButton2)
		if answer != walk.DlgCmdYes {
			return false
		}
		if _, err = km.ImportPrivateKey(req.Name, softwareProvider, key.Private); err != nil {
			showError(err, owner)
			return false
		}
		where = "as a software key (not in the TPM)"
	}
	walk.MsgBox(owner, "Import PuTTY key",
		fmt.Sprintf("Key %q imported %s.%sThe public key is unchanged, so the servers that already know it keep working.", req.Name, where, crlf+crlf),
		walk.MsgBoxIconInformation)
	return true
}
