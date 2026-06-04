package app

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	fyne "fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/dialog"
	"fyne.io/fyne/v2/widget"

	"stopnet/internal/firewall"
	"stopnet/internal/model"
	"stopnet/internal/scanner"
)

type RuntimeInfo struct {
	IsAdministrator bool
	BuildMode       string
}

type UI struct {
	app     fyne.App
	window  fyne.Window
	service firewall.Service
	runtime RuntimeInfo

	pathEntry         *widget.Entry
	recursiveCheck    *widget.Check
	logs              []string
	logList           *widget.List
	rules             []model.RuleInfo
	rulesList         *widget.List
	selectedRuleIndex int
	selectedRuleLabel *widget.Label
	statusLabel       *widget.Label
	buildLabel        *widget.Label
}

func NewUI(app fyne.App, service firewall.Service, runtime RuntimeInfo) *UI {
	window := app.NewWindow("StopNet")
	window.Resize(fyne.NewSize(1080, 720))

	ui := &UI{
		app:               app,
		window:            window,
		service:           service,
		runtime:           runtime,
		selectedRuleIndex: -1,
	}
	ui.build()
	return ui
}

func (u *UI) Run() {
	u.window.ShowAndRun()
}

func (u *UI) build() {
	u.pathEntry = widget.NewEntry()
	u.pathEntry.SetPlaceHolder(`请输入 .exe 文件或文件夹的绝对路径`)

	u.recursiveCheck = widget.NewCheck("包含子目录", nil)
	u.recursiveCheck.SetChecked(true)

	u.statusLabel = widget.NewLabel(u.adminStatusText())
	u.buildLabel = widget.NewLabel(u.buildModeText())

	browseFileButton := widget.NewButton("浏览文件", func() {
		u.chooseFile()
	})
	browseDirButton := widget.NewButton("浏览文件夹", func() {
		u.chooseFolder()
	})

	blockButton := widget.NewButton("封禁", func() {
		u.runAsync(func() {
			path := strings.TrimSpace(u.pathEntry.Text)
			normalized, err := scanner.NormalizePath(path)
			if err != nil {
				u.appendLog(fmt.Sprintf("输入错误: %v", err))
				return
			}
			info, err := os.Stat(normalized)
			if err != nil {
				u.appendLog(fmt.Sprintf("读取失败: %v", err))
				return
			}
			if info.IsDir() {
				u.appendLog("封禁失败[输入校验]: “封禁”只接受单个 .exe 文件路径")
				return
			}
			u.recordResult(u.service.BlockExecutable(normalized))
		})
	})

	batchBlockButton := widget.NewButton("批量封禁", func() {
		u.runAsync(func() {
			path := strings.TrimSpace(u.pathEntry.Text)
			executables, err := scanner.CollectExecutables(path, u.recursiveCheck.Checked)
			if err != nil {
				u.appendLog(fmt.Sprintf("输入错误: %v", err))
				return
			}
			if len(executables) == 0 {
				u.appendLog("批量封禁: 未找到任何 .exe 文件")
				return
			}
			for _, result := range u.service.BlockExecutables(executables) {
				u.recordResult(result)
			}
		})
	})

	unblockButton := widget.NewButton("解除封禁", func() {
		u.runAsync(func() {
			path := strings.TrimSpace(u.pathEntry.Text)
			normalized, err := scanner.NormalizePath(path)
			if err != nil {
				u.appendLog(fmt.Sprintf("输入错误: %v", err))
				return
			}

			info, err := os.Stat(normalized)
			if err != nil {
				u.appendLog(fmt.Sprintf("读取失败: %v", err))
				return
			}

			if info.IsDir() {
				for _, result := range u.service.UnblockByDirectory(normalized, u.recursiveCheck.Checked) {
					u.recordResult(result)
				}
			} else {
				u.recordResult(u.service.UnblockExecutable(normalized))
			}
			u.refreshRules()
		})
	})

	queryButton := widget.NewButton("查询", func() {
		u.runAsync(func() {
			u.refreshRules()
		})
	})

	u.logList = widget.NewList(
		func() int { return len(u.logs) },
		func() fyne.CanvasObject {
			label := widget.NewLabel("")
			label.Wrapping = fyne.TextWrapWord
			return label
		},
		func(id widget.ListItemID, item fyne.CanvasObject) {
			item.(*widget.Label).SetText(u.logs[id])
		},
	)

	u.rulesList = widget.NewList(
		func() int { return len(u.rules) },
		func() fyne.CanvasObject {
			title := widget.NewLabel("")
			title.Wrapping = fyne.TextWrapWord
			detail := widget.NewLabel("")
			detail.Wrapping = fyne.TextWrapWord
			button := widget.NewButton("解除该规则", nil)
			text := container.NewVBox(title, detail)
			return container.NewBorder(nil, nil, nil, button, text)
		},
		func(id widget.ListItemID, item fyne.CanvasObject) {
			border := item.(*fyne.Container)
			text := border.Objects[0].(*fyne.Container)
			title := text.Objects[0].(*widget.Label)
			detail := text.Objects[1].(*widget.Label)
			button := border.Objects[1].(*widget.Button)

			rule := u.rules[id]
			title.SetText(rule.Name)
			detail.SetText(fmt.Sprintf("%s | %s | 已启用=%t", rule.ApplicationPath, rule.Direction, rule.Enabled))
			button.OnTapped = func() {
				ruleCopy := u.rules[id]
				u.runAsync(func() {
					if err := u.service.RemoveRuleByName(ruleCopy.Name); err != nil {
						u.appendLog(fmt.Sprintf("解除失败[Remove]: %s | %v", ruleCopy.ApplicationPath, err))
						return
					}
					u.appendLog(fmt.Sprintf("成功解除: %s", ruleCopy.ApplicationPath))
					u.refreshRules()
				})
			}
		},
	)

	u.rulesList.OnSelected = func(id widget.ListItemID) {
		u.selectedRuleIndex = id
		rule := u.rules[id]
		u.selectedRuleLabel.SetText(fmt.Sprintf("当前选中: %s", rule.ApplicationPath))
	}

	u.selectedRuleLabel = widget.NewLabel("当前选中: 无")

	pathRow := container.NewBorder(nil, nil, nil, container.NewHBox(browseFileButton, browseDirButton), u.pathEntry)
	actionRow := container.NewHBox(blockButton, batchBlockButton, unblockButton, queryButton, u.recursiveCheck)

	rulesPanel := container.NewBorder(
		container.NewVBox(
			widget.NewRichTextFromMarkdown("### 托管规则"),
			widget.NewLabel("这里只显示名称以 `[Forbidden]-` 开头的出站阻断规则。"),
		),
		u.selectedRuleLabel,
		nil,
		nil,
		u.rulesList,
	)

	logPanel := container.NewBorder(
		widget.NewRichTextFromMarkdown("### 操作日志"),
		nil,
		nil,
		nil,
		u.logList,
	)

	split := container.NewVSplit(rulesPanel, logPanel)
	split.Offset = 0.55

	content := container.NewBorder(
		container.NewVBox(
			widget.NewRichTextFromMarkdown("## StopNet"),
			u.statusLabel,
			u.buildLabel,
			pathRow,
			actionRow,
		),
		nil,
		nil,
		nil,
		split,
	)

	u.window.SetContent(container.NewPadded(content))
	u.window.SetMaster()
}

func (u *UI) adminStatusText() string {
	if u.runtime.IsAdministrator {
		return "管理员权限: 已具备"
	}
	return "管理员权限: 未具备。当前进程无法写入防火墙规则，请使用带 manifest 的正式打包版，或右键“以管理员身份运行”。"
}

func (u *UI) buildModeText() string {
	if strings.EqualFold(u.runtime.BuildMode, "release") {
		return "当前为发布构建（GUI），推荐直接双击运行。"
	}
	return "当前为调试构建，可能显示控制台窗口；正式使用请按 README 生成发布版。"
}

func (u *UI) chooseFile() {
	dialog.ShowFileOpen(func(reader fyne.URIReadCloser, err error) {
		if err != nil {
			u.appendLog(fmt.Sprintf("选择文件失败: %v", err))
			return
		}
		if reader == nil {
			return
		}
		defer reader.Close()
		u.pathEntry.SetText(filepath.Clean(reader.URI().Path()))
	}, u.window)
}

func (u *UI) chooseFolder() {
	dialog.ShowFolderOpen(func(uri fyne.ListableURI, err error) {
		if err != nil {
			u.appendLog(fmt.Sprintf("选择文件夹失败: %v", err))
			return
		}
		if uri == nil {
			return
		}
		u.pathEntry.SetText(filepath.Clean(uri.Path()))
	}, u.window)
}

func (u *UI) appendLog(message string) {
	u.logs = append([]string{message}, u.logs...)
	u.logList.Refresh()
}

func (u *UI) recordResult(result model.ActionResult) {
	switch result.Status {
	case "success":
		u.appendLog(fmt.Sprintf("成功%s: %s", successVerb(result.Step), result.Target))
	case "exists":
		u.appendLog(fmt.Sprintf("规则已存在: %s", result.Target))
	case "skipped":
		u.appendLog(fmt.Sprintf("已跳过[%s]: %s | %s", result.Step, result.Target, result.Message))
	case "error":
		if result.Step == "CheckAdministrator" {
			u.appendLog(fmt.Sprintf("权限不足[%s]: %s | %s", result.Step, result.Target, result.Message))
			return
		}
		u.appendLog(fmt.Sprintf("封禁失败[%s]: %s | %s", result.Step, result.Target, result.Message))
	default:
		u.appendLog(fmt.Sprintf("[%s] %s | %s", strings.ToUpper(result.Status), result.Target, result.Message))
	}
}

func successVerb(step string) string {
	if step == "unblock" {
		return "解除"
	}
	return "封禁"
}

func (u *UI) refreshRules() {
	rules, err := u.service.ListManagedRules()
	if err != nil {
		u.appendLog(fmt.Sprintf("查询失败: %v", err))
		return
	}
	u.rules = rules
	u.selectedRuleIndex = -1
	u.selectedRuleLabel.SetText("当前选中: 无")
	u.rulesList.Refresh()
	u.appendLog(fmt.Sprintf("查询完成: 共 %d 条托管规则", len(rules)))
}

func (u *UI) runAsync(fn func()) {
	go func() {
		u.setBusy(true)
		defer u.setBusy(false)
		fn()
	}()
}

func (u *UI) setBusy(busy bool) {
	if busy {
		u.window.SetTitle("StopNet - Working")
		return
	}
	u.window.SetTitle("StopNet")
}
