//go:build windows

package main

import (
	"syscall"
	"unsafe"
)

// enableANSI включает VT-обработку в Windows 10+.
// Возвращает false на Windows 7 — тогда цвета отключаются автоматически.
func enableANSI() bool {
	k32 := syscall.NewLazyDLL("kernel32.dll")
	setConsoleMode := k32.NewProc("SetConsoleMode")

	h, err := syscall.GetStdHandle(syscall.STD_OUTPUT_HANDLE)
	if err != nil {
		return false
	}
	var mode uint32
	if err := syscall.GetConsoleMode(h, &mode); err != nil {
		return false
	}
	const enableVT = 0x0004
	ret, _, _ := setConsoleMode.Call(uintptr(h), uintptr(mode|enableVT))
	return ret != 0
}

// resizeTerminal растягивает окно консоли до rows x cols.
// Работает на Windows 2000+, включая Windows 7.
// Если терминал уже больше — не уменьшает.
func resizeTerminal(rows, cols int) {
	if rows <= 0 {
		return
	}

	k32 := syscall.NewLazyDLL("kernel32.dll")
	getInfo := k32.NewProc("GetConsoleScreenBufferInfo")
	setBuf := k32.NewProc("SetConsoleScreenBufferSize")
	setWin := k32.NewProc("SetConsoleWindowInfo")

	h, err := syscall.GetStdHandle(syscall.STD_OUTPUT_HANDLE)
	if err != nil {
		return
	}

	type coord struct{ X, Y int16 }
	type smallRect struct{ Left, Top, Right, Bottom int16 }
	type csbi struct {
		Size              coord
		CursorPosition    coord
		Attributes        uint16
		Window            smallRect
		MaximumWindowSize coord
	}

	var info csbi
	r, _, _ := getInfo.Call(uintptr(h), uintptr(unsafe.Pointer(&info)))
	if r == 0 {
		return
	}

	curCols := int(info.Window.Right-info.Window.Left) + 1
	curRows := int(info.Window.Bottom-info.Window.Top) + 1

	if cols <= 0 || cols < curCols {
		cols = curCols
	}
	if rows < curRows {
		rows = curRows
	}

	maxCols := int(info.MaximumWindowSize.X)
	maxRows := int(info.MaximumWindowSize.Y)
	if cols > maxCols {
		cols = maxCols
	}
	if rows > maxRows {
		rows = maxRows
	}

	if rows == curRows && cols == curCols {
		return
	}

	// Сначала увеличиваем буфер (он должен быть >= окна)
	size := uintptr(uint16(cols)) | (uintptr(uint16(rows)) << 16)
	setBuf.Call(uintptr(h), size)

	// Затем растягиваем окно на весь буфер
	rect := smallRect{0, 0, int16(cols - 1), int16(rows - 1)}
	setWin.Call(uintptr(h), 1, uintptr(unsafe.Pointer(&rect)))
}
