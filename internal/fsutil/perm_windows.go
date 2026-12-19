//go:build windows

package fsutil

import (
	"fmt"
	"os"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	// fileWriteMask covers standard/generic rights that allow modifying file contents or metadata.
	fileWriteMask = windows.ACCESS_MASK(windows.GENERIC_ALL | windows.GENERIC_WRITE |
		windows.FILE_WRITE_DATA | windows.FILE_APPEND_DATA |
		windows.FILE_WRITE_ATTRIBUTES | windows.FILE_WRITE_EA |
		windows.WRITE_DAC | windows.WRITE_OWNER)

	// fileReadOrWriteMask additionally rejects read access for untrusted principals on config files.
	fileReadOrWriteMask = fileWriteMask | windows.ACCESS_MASK(windows.GENERIC_READ|windows.FILE_READ_DATA)
)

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

func checkWindowsDACL(f *os.File, path, label string, forbiddenMask windows.ACCESS_MASK) error {
	sd, err := windows.GetSecurityInfo(
		windows.Handle(f.Fd()),
		windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION,
	)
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

	worldSID, err := windows.CreateWellKnownSid(windows.WinWorldSid)
	if err != nil {
		return fmt.Errorf("create Everyone SID: %w", err)
	}
	usersSID, err := windows.CreateWellKnownSid(windows.WinBuiltinUsersSid)
	if err != nil {
		return fmt.Errorf("create Users SID: %w", err)
	}
	authUsersSID, err := windows.CreateWellKnownSid(windows.WinAuthenticatedUserSid)
	if err != nil {
		return fmt.Errorf("create Authenticated Users SID: %w", err)
	}

	for i := uint32(0); i < uint32(dacl.AceCount); i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, i, &ace); err != nil {
			return fmt.Errorf("read ACE %d on %s %q: %w", i, label, path, err)
		}
		if ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE {
			continue
		}
		if ace.Header.AceFlags&windows.INHERIT_ONLY_ACE != 0 {
			continue
		}
		if ace.Mask&forbiddenMask == 0 {
			continue
		}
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

// RestrictPrivateFile replaces an opened file's NTFS DACL with a protected owner-only DACL
// granting Full Access solely to the current user, SYSTEM, and BUILTIN\Administrators.
// Callers must hold WRITE_DAC on f (guaranteed for freshly created O_CREATE|O_EXCL files).
func RestrictPrivateFile(f *os.File) error {
	tokUser, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return fmt.Errorf("query current process token user: %w", err)
	}
	sddl := fmt.Sprintf("D:P(A;;FA;;;%s)(A;;FA;;;SY)(A;;FA;;;BA)", tokUser.User.Sid.String())
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		return fmt.Errorf("build private file SDDL: %w", err)
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return fmt.Errorf("extract private file DACL: %w", err)
	}
	return windows.SetSecurityInfo(
		windows.Handle(f.Fd()),
		windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION,
		nil,
		nil,
		dacl,
		nil,
	)
}
