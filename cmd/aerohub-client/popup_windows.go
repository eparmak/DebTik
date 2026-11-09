//go:build windows

package main

import (
	"runtime"
	"strings"
	"sync"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	modUser32 = windows.NewLazySystemDLL("user32.dll")
	modGdi32  = windows.NewLazySystemDLL("gdi32.dll")
	modShell  = windows.NewLazySystemDLL("shell32.dll")

	pRegisterClassEx         = modUser32.NewProc("RegisterClassExW")
	pCreateWindowEx          = modUser32.NewProc("CreateWindowExW")
	pDefWindowProc           = modUser32.NewProc("DefWindowProcW")
	pDestroyWindow           = modUser32.NewProc("DestroyWindow")
	pShowWindow              = modUser32.NewProc("ShowWindow")
	pSetWindowPos            = modUser32.NewProc("SetWindowPos")
	pSetTimer                = modUser32.NewProc("SetTimer")
	pKillTimer               = modUser32.NewProc("KillTimer")
	pBeginPaint              = modUser32.NewProc("BeginPaint")
	pEndPaint                = modUser32.NewProc("EndPaint")
	pDrawText                = modUser32.NewProc("DrawTextW")
	pFillRect                = modUser32.NewProc("FillRect")
	pSystemParametersInfo    = modUser32.NewProc("SystemParametersInfoW")
	pGetMessage              = modUser32.NewProc("GetMessageW")
	pTranslateMessage        = modUser32.NewProc("TranslateMessage")
	pDispatchMessage         = modUser32.NewProc("DispatchMessageW")
	pPostMessage             = modUser32.NewProc("PostMessageW")
	pPostQuitMessage         = modUser32.NewProc("PostQuitMessage")
	pInvalidateRect          = modUser32.NewProc("InvalidateRect")
	pFindWindow              = modUser32.NewProc("FindWindowW")
	pFindWindowEx            = modUser32.NewProc("FindWindowExW")
	pGetWindowThreadProcId   = modUser32.NewProc("GetWindowThreadProcessId")

	pCreateSolidBrush        = modGdi32.NewProc("CreateSolidBrush")
	pDeleteObject            = modGdi32.NewProc("DeleteObject")
	pSetBkMode               = modGdi32.NewProc("SetBkMode")
	pSetTextColor            = modGdi32.NewProc("SetTextColor")
	pCreateFont              = modGdi32.NewProc("CreateFontW")
	pSelectObject            = modGdi32.NewProc("SelectObject")
	pCreateRoundRectRgn      = modGdi32.NewProc("CreateRoundRectRgn")
	pSetWindowRgn            = modUser32.NewProc("SetWindowRgn")

	pShellNotifyIconW        = modShell.NewProc("Shell_NotifyIconW")
)

const (
	wsPopup            = 0x80000000
	wsExTopmost        = 0x00000008
	wsExToolwindow     = 0x00000080
	wsExNoactivate     = 0x08000000
	swShowNoActivate   = 4
	spiGetWorkArea     = 0x0030
	wmPaint            = 0x000F
	wmTimer            = 0x0113
	wmLButtonUp        = 0x0202
	wmDestroy          = 0x0002
	wmUser             = 0x0400
	wmUpdatePopup      = wmUser + 201
	dtSingleLine       = 0x00000020
	dtVCenter          = 0x00000004
	dtWordBreak        = 0x00000010
	dtNoPrefix         = 0x00000800

	nimModify          = 0x00000001
	nimSetVersion      = 0x00000004
	nifInfo            = 0x00000010
	niifInfo           = 0x00000001
	niifError          = 0x00000003
)

type winRect struct {
	Left, Top, Right, Bottom int32
}

type winPaintStruct struct {
	Hdc         windows.Handle
	FErase      int32
	RcPaint     winRect
	FRestore    int32
	FIncUpdate  int32
	RgbReserved [32]byte
}

type winWndClassEx struct {
	Size       uint32
	Style      uint32
	WndProc    uintptr
	ClsExtra   int32
	WndExtra   int32
	Instance   windows.Handle
	Icon       windows.Handle
	Cursor     windows.Handle
	Background windows.Handle
	MenuName   *uint16
	ClassName  *uint16
	IconSm     windows.Handle
}

type winMsg struct {
	Hwnd    windows.Handle
	Message uint32
	Wparam  uintptr
	Lparam  uintptr
	Time    uint32
	Pt      struct{ X, Y int32 }
}

type toastState struct {
	mu      sync.Mutex
	hwnd    windows.Handle
	title   string
	message string
	dotRGB  uint32
	timeout uint32
	isErr   bool
}

var (
	toast        toastState
	classRegOnce sync.Once
)

const toastClassName = "AeroHUBToastWnd"

func toastWndProc(hWnd windows.Handle, message uint32, wParam, lParam uintptr) uintptr {
	switch message {
	case wmPaint:
		var ps winPaintStruct
		hdc, _, _ := pBeginPaint.Call(uintptr(hWnd), uintptr(unsafe.Pointer(&ps)))
		if hdc != 0 {
			toast.mu.Lock()
			title := toast.title
			msg := toast.message
			dotRGB := toast.dotRGB
			toast.mu.Unlock()

			// Background dark fill
			bgBrush, _, _ := pCreateSolidBrush.Call(0x00241818) // #181824 dark navy/charcoal
			pFillRect.Call(hdc, uintptr(unsafe.Pointer(&winRect{0, 0, 320, 72})), bgBrush)
			pDeleteObject.Call(bgBrush)

			// Left status indicator bar
			barBrush, _, _ := pCreateSolidBrush.Call(uintptr(dotRGB))
			pFillRect.Call(hdc, uintptr(unsafe.Pointer(&winRect{0, 0, 5, 72})), barBrush)
			pDeleteObject.Call(barBrush)

			// Transparent text background
			pSetBkMode.Call(hdc, 1)

			// Title Font (Segoe UI, Bold)
			fTitle, _, _ := pCreateFont.Call(
				16, 0, 0, 0, 700, 0, 0, 0, 1, 0, 0, 0, 0,
				uintptr(unsafe.Pointer(windows.StringToUTF16Ptr("Segoe UI"))),
			)
			oldFont, _, _ := pSelectObject.Call(hdc, fTitle)
			pSetTextColor.Call(hdc, 0x00FFFFFF)
			rcTitle := winRect{Left: 16, Top: 10, Right: 308, Bottom: 30}
			pDrawText.Call(hdc, uintptr(unsafe.Pointer(windows.StringToUTF16Ptr(title))), ^uintptr(0), uintptr(unsafe.Pointer(&rcTitle)), dtSingleLine|dtVCenter|dtNoPrefix)

			// Body Font (Segoe UI, Regular)
			fBody, _, _ := pCreateFont.Call(
				13, 0, 0, 0, 400, 0, 0, 0, 1, 0, 0, 0, 0,
				uintptr(unsafe.Pointer(windows.StringToUTF16Ptr("Segoe UI"))),
			)
			pSelectObject.Call(hdc, fBody)
			pSetTextColor.Call(hdc, 0x00D0C8C8)
			rcBody := winRect{Left: 16, Top: 32, Right: 308, Bottom: 64}
			pDrawText.Call(hdc, uintptr(unsafe.Pointer(windows.StringToUTF16Ptr(msg))), ^uintptr(0), uintptr(unsafe.Pointer(&rcBody)), dtWordBreak|dtNoPrefix)

			pSelectObject.Call(hdc, oldFont)
			pDeleteObject.Call(fTitle)
			pDeleteObject.Call(fBody)
			pEndPaint.Call(uintptr(hWnd), uintptr(unsafe.Pointer(&ps)))
		}
		return 0

	case wmUpdatePopup:
		toast.mu.Lock()
		timeout := toast.timeout
		toast.mu.Unlock()
		pSetTimer.Call(uintptr(hWnd), 1, uintptr(timeout), 0)
		pInvalidateRect.Call(uintptr(hWnd), 0, 1)
		return 0

	case wmLButtonUp, wmTimer:
		pKillTimer.Call(uintptr(hWnd), 1)
		pDestroyWindow.Call(uintptr(hWnd))
		return 0

	case wmDestroy:
		toast.mu.Lock()
		toast.hwnd = 0
		toast.mu.Unlock()
		pPostQuitMessage.Call(0)
		return 0
	}

	ret, _, _ := pDefWindowProc.Call(uintptr(hWnd), uintptr(message), wParam, lParam)
	return ret
}

func registerToastClass() {
	classNamePtr, _ := windows.UTF16PtrFromString(toastClassName)
	wcex := winWndClassEx{
		Style:     3, // CS_HREDRAW | CS_VREDRAW
		WndProc:   windows.NewCallback(toastWndProc),
		ClassName: classNamePtr,
	}
	wcex.Size = uint32(unsafe.Sizeof(wcex))
	pRegisterClassEx.Call(uintptr(unsafe.Pointer(&wcex)))
}

func runToastWindow() {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	classRegOnce.Do(registerToastClass)

	var workArea winRect
	pSystemParametersInfo.Call(spiGetWorkArea, 0, uintptr(unsafe.Pointer(&workArea)), 0)

	const width = int32(320)
	const height = int32(72)
	x := workArea.Right - width - 12
	y := workArea.Bottom - height - 12
	if x < 0 {
		x = 10
	}
	if y < 0 {
		y = 10
	}

	classNamePtr, _ := windows.UTF16PtrFromString(toastClassName)
	titlePtr, _ := windows.UTF16PtrFromString("AeroHUB Notification")

	hwnd, _, _ := pCreateWindowEx.Call(
		wsExTopmost|wsExToolwindow|wsExNoactivate,
		uintptr(unsafe.Pointer(classNamePtr)),
		uintptr(unsafe.Pointer(titlePtr)),
		wsPopup,
		uintptr(x), uintptr(y),
		uintptr(width), uintptr(height),
		0, 0, 0, 0,
	)

	if hwnd == 0 {
		return
	}

	// Rounded corners for modern aesthetics
	rgn, _, _ := pCreateRoundRectRgn.Call(0, 0, uintptr(width), uintptr(height), 10, 10)
	if rgn != 0 {
		pSetWindowRgn.Call(hwnd, rgn, 1)
	}

	toast.mu.Lock()
	toast.hwnd = windows.Handle(hwnd)
	timeout := toast.timeout
	toast.mu.Unlock()

	pShowWindow.Call(hwnd, swShowNoActivate)
	pSetTimer.Call(hwnd, 1, uintptr(timeout), 0)

	var msg winMsg
	for {
		ret, _, _ := pGetMessage.Call(uintptr(unsafe.Pointer(&msg)), 0, 0, 0)
		if ret == 0 || ret == ^uintptr(0) {
			break
		}
		pTranslateMessage.Call(uintptr(unsafe.Pointer(&msg)))
		pDispatchMessage.Call(uintptr(unsafe.Pointer(&msg)))
	}
}

// showNotification renders the notification popup and also triggers Shell_NotifyIconW
func showNotification(title, message string, isError bool) {
	// Truncate cleanly if string is too long
	if len(message) > 180 {
		message = message[:177] + "..."
	}

	var dotRGB uint32 = 0x00D8B400 // Cyan / Info default
	timeout := uint32(3500)
	if isError {
		dotRGB = 0x004444EF // Red #ef4444
		timeout = 5000
	} else if strings.HasPrefix(message, "Connected to") {
		dotRGB = 0x0081B910 // Emerald Green #10b981
	} else if message == "Disconnected" {
		dotRGB = 0x00B8A394 // Slate Gray #94a3b8
	}

	toast.mu.Lock()
	toast.title = title
	toast.message = message
	toast.dotRGB = dotRGB
	toast.timeout = timeout
	toast.isErr = isError
	hwnd := toast.hwnd
	toast.mu.Unlock()

	if hwnd != 0 {
		pPostMessage.Call(uintptr(hwnd), wmUpdatePopup, 0, 0)
	} else {
		go runToastWindow()
	}

	// Also update the native tray balloon if Shell_NotifyIcon is active
	showShellBalloon(title, message, isError)
}

// Exact 64-bit Windows NOTIFYICONDATAW structure (976 bytes)
type notifyIconDataExact struct {
	Size             uint32
	Wnd              windows.Handle
	ID, Flags, Msg   uint32
	Icon             windows.Handle
	Tip              [128]uint16
	State, StateMask uint32
	Info             [256]uint16
	TimeoutOrVersion uint32 // Exact 4-byte union
	InfoTitle        [64]uint16
	InfoFlags        uint32
	GuidItem         windows.GUID
	BalloonIcon      windows.Handle
}

func showShellBalloon(title, text string, isError bool) {
	classNamePtr, _ := windows.UTF16PtrFromString("SystrayClass")
	hwnd, _, _ := pFindWindow.Call(uintptr(unsafe.Pointer(classNamePtr)), 0)
	if hwnd == 0 {
		return
	}

	// Instruct Shell to use version 4 notifications
	var verNID notifyIconDataExact
	verNID.Size = uint32(unsafe.Sizeof(verNID))
	verNID.Wnd = windows.Handle(hwnd)
	verNID.ID = 100
	verNID.TimeoutOrVersion = 4 // NOTIFYICON_VERSION_4
	pShellNotifyIconW.Call(nimSetVersion, uintptr(unsafe.Pointer(&verNID)))

	var nid notifyIconDataExact
	nid.Size = uint32(unsafe.Sizeof(nid))
	nid.Wnd = windows.Handle(hwnd)
	nid.ID = 100
	nid.Flags = nifInfo

	titleRunes := []rune(title)
	if len(titleRunes) > 60 {
		titleRunes = append(titleRunes[:57], '.', '.', '.')
	}
	textRunes := []rune(text)
	if len(textRunes) > 250 {
		textRunes = append(textRunes[:247], '.', '.', '.')
	}

	copy(nid.InfoTitle[:], windows.StringToUTF16(string(titleRunes)))
	copy(nid.Info[:], windows.StringToUTF16(string(textRunes)))
	if isError {
		nid.InfoFlags = niifError
	} else {
		nid.InfoFlags = niifInfo
	}
	nid.TimeoutOrVersion = 3000

	pShellNotifyIconW.Call(nimModify, uintptr(unsafe.Pointer(&nid)))
}
