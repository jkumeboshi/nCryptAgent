package ui

import (
	"github.com/lxn/walk"
	. "github.com/lxn/walk/declarative"
)

// askText shows a small dialog with one text field. ok is false if cancelled.
func askText(owner walk.Form, title, prompt, initial string) (text string, ok bool) {
	var dlg *walk.Dialog
	var edit *walk.LineEdit
	var okBtn *walk.PushButton
	var value string // read before the dialog is destroyed
	res, err := Dialog{
		AssignTo:      &dlg,
		Title:         title,
		Icon:          appIcon(),
		DefaultButton: &okBtn,
		MinSize:       Size{Width: 360},
		Layout:        VBox{Margins: Margins{Left: 12, Top: 12, Right: 12, Bottom: 12}, Spacing: 8},
		Children: []Widget{
			Label{Text: prompt},
			LineEdit{AssignTo: &edit, Text: initial},
			Composite{
				Layout: HBox{MarginsZero: true},
				Children: []Widget{
					HSpacer{},
					PushButton{AssignTo: &okBtn, Text: "OK", MinSize: Size{Width: 90}, OnClicked: func() { value = edit.Text(); dlg.Accept() }},
					PushButton{Text: "Cancel", MinSize: Size{Width: 90}, OnClicked: func() { dlg.Cancel() }},
				},
			},
		},
	}.Run(owner)
	if err != nil || res != walk.DlgCmdOK {
		return "", false
	}
	return value, true
}
