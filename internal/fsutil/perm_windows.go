//go:build windows

// Windows implementation of NTFS DACL inspection and owner-only hardening for
// config and script files.
//
// Because os.Lstat synthesizes POSIX mode bits on Windows, pre-open checks are
// no-ops and security enforcement runs strictly against the opened file handle
// via GetSecurityInfo (closing TOCTOU races). RestrictPrivateFile reopens the
// existing handle with WRITE_DAC via kernel32 ReOpenFile and applies a protected
// owner/SYSTEM/Administrators DACL.
package fsutil

import (
	"fmt"
	"os"
	"runtime"
	"sync"
	"unsafe"

	"golang.org/x/sys/windows"
)

// --- Access Masks and Cached SIDs ---

const (
	// fileWriteMask covers standard/generic rights that allow modifying file contents or metadata.
	fileWriteMask = windows.ACCESS_MASK(windows.GENERIC_ALL | windows.GENERIC_WRITE |
		windows.FILE_WRITE_DATA | windows.FILE_APPEND_DATA |
		windows.FILE_WRITE_ATTRIBUTES | windows.FILE_WRITE_EA |
		windows.WRITE_DAC | windows.WRITE_OWNER)

	// fileReadOrWriteMask additionally rejects read access for untrusted principals on config files.
	fileReadOrWriteMask = fileWriteMask | windows.ACCESS_MASK(windows.GENERIC_READ|windows.FILE_READ_DATA)
)

var (
	wellKnownSIDsOnce sync.Once
	worldSIDCache     *windows.SID
	usersSIDCache     *windows.SID
	authUsersSIDCache *windows.SID
	wellKnownSIDsErr  error
	procReOpenFile    = windows.NewLazySystemDLL("kernel32.dll").NewProc("ReOpenFile")
)

// loadWellKnownSIDs lazily initializes and caches SIDs for Everyone,
// BUILTIN\Users, and NT AUTHORITY\Authenticated Users once per process.
func loadWellKnownSIDs() (*windows.SID, *windows.SID, *windows.SID, error) {
	wellKnownSIDsOnce.Do(func() {
		worldSIDCache, wellKnownSIDsErr = windows.CreateWellKnownSid(windows.WinWorldSid)
		if wellKnownSIDsErr != nil {
			return
		}
		usersSIDCache, wellKnownSIDsErr = windows.CreateWellKnownSid(windows.WinBuiltinUsersSid)
		if wellKnownSIDsErr != nil {
			return
		}
		authUsersSIDCache, wellKnownSIDsErr = windows.CreateWellKnownSid(windows.WinAuthenticatedUserSid)
	})
	return worldSIDCache, usersSIDCache, authUsersSIDCache, wellKnownSIDsErr
}

// --- Config and Script DACL Checks ---

// CheckConfigPreOpen is a no-op on Windows because os.Lstat synthesizes 0666/0444 POSIX bits.
// The real NTFS DACL is verified on the opened handle in CheckConfigFile.
func CheckConfigPreOpen(_ os.FileInfo, _ string) error {
	return nil
}

// CheckConfigFile verifies that an opened config file's NTFS DACL does not grant read or write
// access to Everyone, BUILTIN\Users, or NT AUTHORITY\Authenticated Users.
func CheckConfigFile(f *os.File, _ os.FileInfo, path string) error {
	return checkWindowsDACL(f, path, "config", fileReadOrWriteMask)
}

// CheckScriptPreOpen is a no-op on Windows because os.Lstat synthesizes 0666/0444 POSIX bits.
// The real NTFS DACL is verified on the opened handle in CheckScriptFile.
func CheckScriptPreOpen(_ os.FileInfo, _ string) error {
	return nil
}

// CheckScriptFile verifies that an opened script file's NTFS DACL does not grant write access
// to Everyone, BUILTIN\Users, or NT AUTHORITY\Authenticated Users.
func CheckScriptFile(f *os.File, _ os.FileInfo, path string) error {
	return checkWindowsDACL(f, path, "script", fileWriteMask)
}

// checkWindowsDACL inspects the opened file handle's NTFS DACL and rejects NULL
// DACLs or any non-inherit-only ACCESS_ALLOWED_ACE granting bits in forbiddenMask
// to Everyone, BUILTIN\Users, or Authenticated Users.
func checkWindowsDACL(f *os.File, path, label string, forbiddenMask windows.ACCESS_MASK) error {
	sd, err := windows.GetSecurityInfo(
		windows.Handle(f.Fd()),
		windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION,
	)
	// Prevent GC from closing f's underlying handle while GetSecurityInfo uses Fd().
	runtime.KeepAlive(f)
	if err != nil {
		return fmt.Errorf("inspect %s %q NTFS ACL: %w", label, path, err)
	}

	dacl, _, err := sd.DACL()
	if err != nil {
		return fmt.Errorf("read %s %q DACL: %w", label, path, err)
	}
	// A nil DACL on a Windows security descriptor grants full access to everyone.
	if dacl == nil {
		return fmt.Errorf("%s %q has an unrestricted NULL DACL", label, path)
	}

	worldSID, usersSID, authUsersSID, err := loadWellKnownSIDs()
	if err != nil {
		return fmt.Errorf("create well-known SIDs: %w", err)
	}

	for i := uint32(0); i < uint32(dacl.AceCount); i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, i, &ace); err != nil {
			return fmt.Errorf("read ACE %d on %s %q: %w", i, label, path, err)
		}
		if ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE {
			continue
		}
		// Inherit-only ACEs apply to child objects, not directly to this file.
		if ace.Header.AceFlags&windows.INHERIT_ONLY_ACE != 0 {
			continue
		}
		if ace.Mask&forbiddenMask == 0 {
			continue
		}
		// #nosec G103 -- required Win32 API cast to read variable-length SID from ACCESS_ALLOWED_ACE
		sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
		if sid.Equals(worldSID) {
			return fmt.Errorf("%s %q NTFS ACL grants access to Everyone (mask 0x%x)", label, path, ace.Mask)
		}
		if sid.Equals(usersSID) {
			return fmt.Errorf("%s %q NTFS ACL grants access to BUILTIN\\Users (mask 0x%x)", label, path, ace.Mask)
		}
		if sid.Equals(authUsersSID) {
			return fmt.Errorf("%s %q NTFS ACL grants access to Authenticated Users (mask 0x%x)", label, path, ace.Mask)
		}
	}
	return nil
}

// --- Private File DACL Restriction ---

// RestrictPrivateFile replaces an opened file's NTFS DACL with a protected owner-only DACL
// granting Full Access solely to the current user, SYSTEM, and BUILTIN\Administrators.
// It reopens a WRITE_DAC handle directly from f to remain TOCTOU-safe because os.Root.OpenFile
// does not request WRITE_DAC on Windows.
func RestrictPrivateFile(f *os.File) error {
	var token windows.Token
	if err := windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_QUERY, &token); err != nil {
		return fmt.Errorf("open current process token: %w", err)
	}
	defer func() { _ = token.Close() }()

	tokUser, err := token.GetTokenUser()
	if err != nil {
		return fmt.Errorf("query current process token user: %w", err)
	}
	// D:P disables ACL inheritance; grant Full Access only to current user, SYSTEM, and Administrators.
	sddl := fmt.Sprintf("D:P(A;;FA;;;%s)(A;;FA;;;SY)(A;;FA;;;BA)", tokUser.User.Sid.String())
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		return fmt.Errorf("build private file SDDL: %w", err)
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return fmt.Errorf("extract private file DACL: %w", err)
	}

	// #nosec G103 -- required Win32 ReOpenFile call using kernel32.dll for handle-based WRITE_DAC
	r1, _, callErr := procReOpenFile.Call(
		f.Fd(),
		uintptr(windows.READ_CONTROL|windows.WRITE_DAC),
		uintptr(windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE),
		0,
	)
	runtime.KeepAlive(f)
	dacHandle := windows.Handle(r1)
	if dacHandle == windows.InvalidHandle {
		return fmt.Errorf("reopen private file for WRITE_DAC: %w", callErr)
	}
	defer func() { _ = windows.CloseHandle(dacHandle) }()

	if err := windows.SetSecurityInfo(
		dacHandle,
		windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION,
		nil,
		nil,
		dacl,
		nil,
	); err != nil {
		return fmt.Errorf("set private file DACL: %w", err)
	}
	return nil
}
