//go:build windows

package store

import (
	"fmt"
	"os/user"
	"sync"
	"syscall"
	"unsafe"
)

var (
	privateUserOnce           sync.Once
	privateUserSID            string
	privateUserErr            error
	securityDLL               = syscall.NewLazyDLL("advapi32.dll")
	convertSecurityDescriptor = securityDLL.NewProc("ConvertStringSecurityDescriptorToSecurityDescriptorW")
	setFileSecurity           = securityDLL.NewProc("SetFileSecurityW")
	freeLocal                 = syscall.NewLazyDLL("kernel32.dll").NewProc("LocalFree")
)

// os.Chmod on Windows only toggles the read-only attribute. Set a protected
// DACL instead: only the current user's SID gets access, with inheritance for
// files/directories inside the private data directory.
func restrictPrivate(path string, directory bool) error {
	privateUserOnce.Do(func() {
		current, err := user.Current()
		if err != nil {
			privateUserErr = err
			return
		}
		privateUserSID = current.Uid
	})
	if privateUserErr != nil {
		return privateUserErr
	}
	flags := ""
	if directory {
		flags = "OICI"
	}
	sddl, err := syscall.UTF16PtrFromString("D:P(A;" + flags + ";FA;;;" + privateUserSID + ")")
	if err != nil {
		return err
	}
	var descriptor uintptr
	ok, _, callErr := convertSecurityDescriptor.Call(uintptr(unsafe.Pointer(sddl)), 1, uintptr(unsafe.Pointer(&descriptor)), 0)
	if ok == 0 {
		return fmt.Errorf("create private security descriptor: %w", callErr)
	}
	defer freeLocal.Call(descriptor)
	filename, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		return err
	}
	const daclSecurityInformation = 0x00000004
	const protectedDACL = 0x80000000
	ok, _, callErr = setFileSecurity.Call(uintptr(unsafe.Pointer(filename)), daclSecurityInformation|protectedDACL, descriptor)
	if ok == 0 {
		return fmt.Errorf("restrict private file ACL: %w", callErr)
	}
	return nil
}
