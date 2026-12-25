package main

import (
	"log"
	"runtime/debug"
	"sync"

	"github.com/egoist/mygo"

	"netlens/internal/netdiag"
)

// MenuAction notifies the active window when a menu item shortcut is triggered.
var MenuAction = mygo.NewEvent[string]("menu-action")

// WatchdogUpdate streams background anomaly watchdog status snapshots to the active window.
var WatchdogUpdate = mygo.NewEvent[netdiag.WatchdogStatus]("watchdog-update")

func main() {
	debug.SetGCPercent(50)
	debug.SetMemoryLimit(64 << 20)

	app := mygo.App
	app.SetName("NetLens")

	svc := newNetLensService()
	mygo.Bind(svc)

	var (
		mu      sync.Mutex
		mainWin *mygo.Window
	)

	svc.setWatchdogCallbacks(
		func(st netdiag.WatchdogStatus) {
			mu.Lock()
			w := mainWin
			mu.Unlock()
			if w != nil {
				_ = WatchdogUpdate.Emit(w, st)
			}
		},
		func(ev netdiag.WatchdogEvent) {
			if !app.IsReady() {
				return
			}
			n := mygo.NewNotification(mygo.NotificationOptions{
				Title:    "NetLens 网络异常预警",
				Subtitle: ev.Title,
				Body:     ev.Detail,
			})
			_ = n.Show()
		},
	)

	openWindow := func() {
		mu.Lock()
		defer mu.Unlock()

		if mainWin != nil {
			mainWin.Focus()
			return
		}

		win := mygo.NewWindow(mygo.WindowOptions{
			Title:                "NetLens",
			Width:                1200,
			Height:               800,
			MinWidth:             920,
			MinHeight:            620,
			TitleBarStyle:        mygo.TitleBarHiddenInset,
			TitleBarHeight:       54,
			TrafficLightPosition: &mygo.Point{X: 16, Y: 18},
			Transparent:          true,
			Vibrancy:             mygo.VibrancyUnderWindow,
			StateKey:             "main",
			URL:                  "/",
		})
		mainWin = win
		win.OnClosed(func() {
			svc.cancelAllOps()
			mu.Lock()
			mainWin = nil
			mu.Unlock()
		})
	}

	app.WhenReady(func() {
		app.SetMenu(mygo.NewMenu([]*mygo.MenuItem{
			{Role: mygo.RoleAppMenu},
			{Label: "诊断", Submenu: []*mygo.MenuItem{
				{Label: "重新全面诊断", Accelerator: "CmdOrCtrl+R", Click: func(*mygo.MenuItem, *mygo.Window) {
					mu.Lock()
					w := mainWin
					mu.Unlock()
					if w != nil {
						_ = MenuAction.Emit(w, "diagnose")
					}
				}},
				{Label: "导出诊断报告…", Accelerator: "CmdOrCtrl+E", Click: func(*mygo.MenuItem, *mygo.Window) {
					mu.Lock()
					w := mainWin
					mu.Unlock()
					if w != nil {
						_ = MenuAction.Emit(w, "export")
					}
				}},
				mygo.Separator(),
				{Role: mygo.RoleClose},
			}},
			{Role: mygo.RoleEditMenu},
			{Role: mygo.RoleViewMenu},
			{Role: mygo.RoleWindowMenu},
		}))

		openWindow()
	})

	app.OnWindowAllClosed(func() {
		svc.cancelAllOps()
		app.Quit()
	})

	app.OnActivate(func(hasVisibleWindows bool) {
		if !hasVisibleWindows {
			openWindow()
		}
	})

	if err := app.Run(); err != nil {
		log.Fatal(err)
	}
}
