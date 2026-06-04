package main

import (
	fyneapp "fyne.io/fyne/v2/app"

	"stopnet/internal/app"
	"stopnet/internal/elevate"
	"stopnet/internal/firewall"
)

var BuildMode = "debug"

func main() {
	fwService := firewall.NewService()
	fyneApp := fyneapp.NewWithID("com.stopnet.app")

	ui := app.NewUI(fyneApp, fwService, app.RuntimeInfo{
		IsAdministrator: elevate.IsAdministrator(),
		BuildMode:       BuildMode,
	})
	ui.Run()
}
