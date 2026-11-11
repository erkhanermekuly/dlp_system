//go:build windows

package main

import (
	"fmt"
	"math/big"
	"os"
	"syscall"
	"unsafe"
)

var getFileInformationByHandleEx = syscall.NewLazyDLL("kernel32.dll").NewProc("GetFileInformationByHandleEx")

// fileIDInfo is FILE_INFO_BY_HANDLE_CLASS.FileIdInfo.
const fileIDInfo = 18

// identity names the file itself, whatever its path: "<volume serial number>:<file identifier>".
// These are the numbers the collector of release 0.5.0 wrote (st_dev and st_ino of Python's os.stat),
// so its checkpoint files stay valid and the identifiers of already delivered lines do not change.
func identity(file *os.File) (string, error) {
	handle := syscall.Handle(file.Fd())
	var info struct {
		VolumeSerialNumber uint64
		FileID             [16]byte // a 128-bit number, lowest byte first
	}
	if ok, _, _ := getFileInformationByHandleEx.Call(uintptr(handle), fileIDInfo, uintptr(unsafe.Pointer(&info)), unsafe.Sizeof(info)); ok != 0 {
		number := make([]byte, len(info.FileID))
		for i, part := range info.FileID {
			number[len(number)-1-i] = part
		}
		return fmt.Sprintf("%d:%s", info.VolumeSerialNumber, new(big.Int).SetBytes(number)), nil
	}
	// A file system without 128-bit identifiers: the classic 32-bit serial number and 64-bit file index.
	var basic syscall.ByHandleFileInformation
	if err := syscall.GetFileInformationByHandle(handle, &basic); err != nil {
		return "", err
	}
	return fmt.Sprintf("%d:%d", basic.VolumeSerialNumber, uint64(basic.FileIndexHigh)<<32|uint64(basic.FileIndexLow)), nil
}
