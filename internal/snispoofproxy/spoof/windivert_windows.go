//go:build windows

package spoof

import (
	"fmt"
	"path/filepath"
	"runtime"
	"sync"
	"unsafe"

	"golang.org/x/sys/windows"

	"c2ray/internal/snispoofproxy/packet"
)

const (
	wdLayerNetwork   uint64 = 0
	wdFlagDefault    uint64 = 0
	wdFlagSniff      uint64 = 1
	wdShutdownBoth   uint32 = 3 // WINDIVERT_SHUTDOWN_RECV(1) | WINDIVERT_SHUTDOWN_SEND(2)
	wdParamVerMajor  uint32 = 3
	wdParamVerMinor  uint32 = 4
	wdMTUMax                = 40 + 0xffff
	wdFileDevNetwork        = 0x00000012
	wdMethodInDirect        = 1
	wdMethodOutDirect       = 2
	wdFileReadData          = 1
	wdFileWriteData         = 2

	wdIoCtlRecv     uint32 = (wdFileDevNetwork << 16) | (wdFileReadData << 14) | (0x923 << 2) | wdMethodOutDirect
	wdIoCtlSend     uint32 = (wdFileDevNetwork << 16) | ((wdFileReadData | wdFileWriteData) << 14) | (0x924 << 2) | wdMethodInDirect
	wdIoCtlGetParam uint32 = (wdFileDevNetwork << 16) | (wdFileReadData << 14) | (0x926 << 2) | wdMethodOutDirect
	wdIoCtlShutdown uint32 = (wdFileDevNetwork << 16) | ((wdFileReadData | wdFileWriteData) << 14) | (0x927 << 2) | wdMethodInDirect
)

// wdAddress matches WINDIVERT_ADDRESS (80 bytes) in WinDivert 2.x.
type wdAddress struct {
	Timestamp int64
	Layer     uint8
	Event     uint8
	Flags     uint8
	_         uint8
	Length    uint32
	Union     [64]uint8
}

type wdIoCtl struct {
	b1, b2, b3, b4 uint32
}

type wdRecv struct {
	Addr       uint64
	AddrLenPtr uint64
}

type wdSend struct {
	Addr    uint64
	AddrLen uint64
}

type wdShutdown struct {
	How uint32
	_   uint32
	_   uint64
}

type wdGetParam struct {
	Param uint32
	_     uint32
	Value uint64
}

var (
	wdMu       sync.Mutex
	wdDLL      *windows.DLL
	wdOpenProc *windows.Proc
	wdLoaded   string
)

func ensureWinDivertLoaded(driverDir string) error {
	wdMu.Lock()
	defer wdMu.Unlock()

	if wdOpenProc != nil {
		return nil
	}

	dllName := "WinDivert.dll"
	if driverDir != "" {
		dllName = filepath.Join(driverDir, "WinDivert.dll")
	}

	dll, err := windows.LoadDLL(dllName)
	if err != nil {
		return fmt.Errorf("load %s: %w", dllName, err)
	}
	proc, err := dll.FindProc("WinDivertOpen")
	if err != nil {
		_ = dll.Release()
		return fmt.Errorf("find WinDivertOpen in %s: %w", dllName, err)
	}
	wdDLL = dll
	wdOpenProc = proc
	wdLoaded = dllName
	return nil
}

type wdHandle struct {
	h           windows.Handle
	rOverlapped windows.Overlapped
	wOverlapped windows.Overlapped
}

func openWinDivert(driverDir, filter string, layer uint64, priority int16, flags uint64) (*wdHandle, error) {
	if err := ensureWinDivertLoaded(driverDir); err != nil {
		return nil, err
	}

	filterPtr, err := windows.BytePtrFromString(filter)
	if err != nil {
		return nil, err
	}

	runtime.LockOSThread()
	hd, _, callErr := wdOpenProc.Call(
		uintptr(unsafe.Pointer(filterPtr)),
		uintptr(layer),
		uintptr(priority),
		uintptr(flags),
	)
	runtime.UnlockOSThread()

	if windows.Handle(hd) == windows.InvalidHandle {
		return nil, callErr
	}

	rEvent, _ := windows.CreateEvent(nil, 0, 0, nil)
	wEvent, _ := windows.CreateEvent(nil, 0, 0, nil)
	return &wdHandle{
		h:           windows.Handle(hd),
		rOverlapped: windows.Overlapped{HEvent: rEvent},
		wOverlapped: windows.Overlapped{HEvent: wEvent},
	}, nil
}

func wdIOControlEx(h windows.Handle, code uint32, ioctl unsafe.Pointer, buf *byte, bufLen uint32, overlapped *windows.Overlapped) (uint32, error) {
	var iolen uint32
	err := windows.DeviceIoControl(h, code, (*byte)(ioctl), uint32(unsafe.Sizeof(wdIoCtl{})), buf, bufLen, &iolen, overlapped)
	if err != windows.ERROR_IO_PENDING {
		return iolen, err
	}
	err = windows.GetOverlappedResult(h, overlapped, &iolen, true)
	return iolen, err
}

func wdIOControl(h windows.Handle, code uint32, ioctl unsafe.Pointer, buf *byte, bufLen uint32) (uint32, error) {
	ev, _ := windows.CreateEvent(nil, 0, 0, nil)
	ov := windows.Overlapped{HEvent: ev}
	n, err := wdIOControlEx(h, code, ioctl, buf, bufLen, &ov)
	_ = windows.CloseHandle(ev)
	return n, err
}

func (h *wdHandle) Recv(buffer []byte, addr *wdAddress) (uint, error) {
	addrLen := uint(unsafe.Sizeof(wdAddress{}))
	recv := wdRecv{
		Addr:       uint64(uintptr(unsafe.Pointer(addr))),
		AddrLenPtr: uint64(uintptr(unsafe.Pointer(&addrLen))),
	}
	n, err := wdIOControlEx(h.h, wdIoCtlRecv, unsafe.Pointer(&recv), &buffer[0], uint32(len(buffer)), &h.rOverlapped)
	return uint(n), err
}

func (h *wdHandle) Send(buffer []byte, addr *wdAddress) (uint, error) {
	send := wdSend{
		Addr:    uint64(uintptr(unsafe.Pointer(addr))),
		AddrLen: uint64(unsafe.Sizeof(wdAddress{})),
	}
	n, err := wdIOControlEx(h.h, wdIoCtlSend, unsafe.Pointer(&send), &buffer[0], uint32(len(buffer)), &h.wOverlapped)
	return uint(n), err
}

func (h *wdHandle) Shutdown(how uint32) error {
	sh := wdShutdown{How: how}
	_, err := wdIOControl(h.h, wdIoCtlShutdown, unsafe.Pointer(&sh), nil, 0)
	return err
}

func (h *wdHandle) Close() error {
	_ = windows.CloseHandle(h.rOverlapped.HEvent)
	_ = windows.CloseHandle(h.wOverlapped.HEvent)
	return windows.CloseHandle(h.h)
}

func isWinDivertStopErr(err error) bool {
	return err == windows.ERROR_NO_DATA ||
		err == windows.ERROR_OPERATION_ABORTED ||
		err == windows.ERROR_INVALID_HANDLE
}

func markChecksumsValid(addr *wdAddress, isIPv6 bool) {
	if isIPv6 {
		addr.Flags |= packet.AddrFlagIPv6 | packet.AddrFlagTCPChecksum
	} else {
		addr.Flags |= packet.AddrFlagIPChecksum | packet.AddrFlagTCPChecksum
	}
}
