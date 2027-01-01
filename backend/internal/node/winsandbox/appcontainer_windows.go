//go:build windows

package winsandbox

import (
	"fmt"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	// HRESULT_FROM_WIN32(ERROR_ALREADY_EXISTS)
	hresultAlreadyExists uint32 = 0x800700B7

	// PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES = ProcThreadAttributeValue(9, FALSE, TRUE, FALSE)
	procThreadAttributeSecurityCapabilities uintptr = 0x00020009
)

var (
	modUserenv                                  = windows.NewLazySystemDLL("userenv.dll")
	procCreateAppContainerProfile               = modUserenv.NewProc("CreateAppContainerProfile")
	procDeriveAppContainerSidFromAppContainerNm = modUserenv.NewProc("DeriveAppContainerSidFromAppContainerName")
	procDeleteAppContainerProfile               = modUserenv.NewProc("DeleteAppContainerProfile")
)

// securityCapabilities mirrors Win32 SECURITY_CAPABILITIES on 64-bit Windows.
type securityCapabilities struct {
	AppContainerSid *windows.SID
	Capabilities    *windows.SIDAndAttributes
	CapabilityCount uint32
	Reserved        uint32
}

func checkAppContainerAPIs() error {
	for _, p := range []*windows.LazyProc{
		procCreateAppContainerProfile,
		procDeriveAppContainerSidFromAppContainerNm,
		procDeleteAppContainerProfile,
	} {
		if err := p.Find(); err != nil {
			return err
		}
	}
	return nil
}

// ensureAppContainerProfile creates the named AppContainer profile with zero
// capabilities, or derives its SID if the profile already exists.
// The caller must free the returned SID with windows.FreeSid.
func ensureAppContainerProfile(name, displayName, description string) (*windows.SID, error) {
	namePtr, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return nil, err
	}
	dispPtr, err := windows.UTF16PtrFromString(displayName)
	if err != nil {
		return nil, err
	}
	descPtr, err := windows.UTF16PtrFromString(description)
	if err != nil {
		return nil, err
	}

	var sid *windows.SID
	hr, _, _ := procCreateAppContainerProfile.Call(
		uintptr(unsafe.Pointer(namePtr)),
		uintptr(unsafe.Pointer(dispPtr)),
		uintptr(unsafe.Pointer(descPtr)),
		0, // pCapabilities = nil (zero capabilities: no internet, no LAN, no localhost)
		0, // dwCapabilityCount = 0
		uintptr(unsafe.Pointer(&sid)),
	)
	if hr == 0 && sid != nil {
		return sid, nil
	}
	if uint32(hr) == hresultAlreadyExists {
		return deriveAppContainerSid(name)
	}
	return nil, fmt.Errorf("CreateAppContainerProfile hresult=0x%08x", uint32(hr))
}

func deriveAppContainerSid(name string) (*windows.SID, error) {
	namePtr, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return nil, err
	}
	var sid *windows.SID
	hr, _, _ := procDeriveAppContainerSidFromAppContainerNm.Call(
		uintptr(unsafe.Pointer(namePtr)),
		uintptr(unsafe.Pointer(&sid)),
	)
	if hr != 0 || sid == nil {
		return nil, fmt.Errorf("DeriveAppContainerSidFromAppContainerName hresult=0x%08x", uint32(hr))
	}
	return sid, nil
}

func deleteAppContainerProfile(name string) error {
	namePtr, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return err
	}
	hr, _, _ := procDeleteAppContainerProfile.Call(uintptr(unsafe.Pointer(namePtr)))
	if hr == 0 {
		return nil
	}
	// ERROR_FILE_NOT_FOUND / ERROR_NOT_FOUND are benign on cleanup.
	code := uint32(hr) & 0xFFFF
	if code == uint32(syscall.ERROR_FILE_NOT_FOUND) || code == uint32(windows.ERROR_NOT_FOUND) {
		return nil
	}
	return fmt.Errorf("DeleteAppContainerProfile hresult=0x%08x", uint32(hr))
}
