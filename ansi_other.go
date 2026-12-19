//go:build !windows

package main

import (
	"fmt"
	"os"
	"syscall"
	"unsafe"
)

func enableANSI() bool { return true }

type winsize struct {
	Row, Col, Xpixel, Ypixel uint16
}

// resizeTerminal пытается растянуть окно терминала.
// Использует ioctl TIOCGWINSZ для определения текущего размера
// и ANSI-последовательность CSI 8;rows;cols t для изменения.
// Поддерживается xterm, gnome-terminal, konsole, alacritty и большинством современных терминалов.
// В tmux/screen может не сработать — тогда вывод просто печатается без изменения размера.
func resizeTerminal(rows, cols int) {
	if rows <= 0 {
		return
	}

	ws := &winsize{}
	_, _, errno := syscall.Syscall(
		syscall.SYS_IOCTL,
		os.Stdout.Fd(),
		uintptr(syscall.TIOCGWINSZ),
		uintptr(unsafe.Pointer(ws)),
	)

	curCols := int(ws.Col)
	curRows := int(ws.Row)
	if errno != 0 {
		curCols = 80
		curRows = 24
	}

	if cols <= 0 || cols < curCols {
		cols = curCols
	}
	if rows < curRows {
		rows = curRows
	}
	if rows == curRows && cols == curCols {
		return
	}

	// CSI 8 ; rows ; cols t — «Resize text area to rows x cols»
	fmt.Fprintf(os.Stdout, "\033[8;%d;%dt", rows, cols)
}
