//go:build windows

// Package testutil provides compiler-isolated cross-platform filesystem and ACL helpers
// for winrm-cli tests. It must only be imported from *_test.go files.
//
// Core components (Windows implementation):
//   - CurrentUserSID / SetProtectedDACL / RestrictDirOwnerOnly: builds protected NTFS
//     DACLs to prevent tests from inheriting broad ACEs from %TEMP%.
//   - MakePrivateTempDir / MakePrivateTempDirInWD: creates owner-only temp directories.
//   - GrantUsersReadACE / GrantUsersWriteACE: injects BUILTIN\Users ACEs for negative tests.
//   - MakeDirJunction / IsSymlinkPrivError: unprivileged directory-junction fallback and
//     ERROR_PRIVILEGE_NOT_HELD detection for os.Symlink.
package testutil

import (
	"errors"
	"os"
	"os/exec"
	"testing"

	"golang.org/x/sys/windows"
)

// --- Token SID and Protected DACL Helpers ---

// CurrentUserSID returns a copy of the current process token user's SID.
func CurrentUserSID(t *testing.T) *windows.SID {
	t.Helper()
	var token windows.Token
	if err := windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_QUERY, &token); err != nil {
		t.Fatalf("OpenProcessToken: %v", err)
	}
	defer func() { _ = token.Close() }()

	tu, err := token.GetTokenUser()
	if err != nil {
		t.Fatalf("GetTokenUser: %v", err)
	}
	sidCopy, err := tu.User.Sid.Copy()
	if err != nil {
		t.Fatalf("SID.Copy: %v", err)
	}
	return sidCopy
}

// SetProtectedDACL replaces path's NTFS DACL with a protected DACL built from entries.
func SetProtectedDACL(t *testing.T, path string, entries []windows.EXPLICIT_ACCESS) {
	t.Helper()
	dacl, err := windows.ACLFromEntries(entries, nil)
	if err != nil {
		t.Fatalf("ACLFromEntries: %v", err)
	}
	if err := windows.SetNamedSecurityInfo(
		path,
		windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION,
		nil, nil, dacl, nil,
	); err != nil {
		t.Fatalf("SetNamedSecurityInfo(%q): %v", path, err)
	}
}

// RestrictDirOwnerOnly replaces dir's NTFS DACL with a protected owner-only inheritable DACL
// so files created beneath it do not inherit broad ACEs from %TEMP% (e.g. Authenticated Users).
func RestrictDirOwnerOnly(t *testing.T, dir string) {
	t.Helper()
	userSID := CurrentUserSID(t)
	SetProtectedDACL(t, dir, []windows.EXPLICIT_ACCESS{
		{
			AccessPermissions: windows.GENERIC_ALL,
			AccessMode:        windows.GRANT_ACCESS,
			Inheritance:       windows.SUB_CONTAINERS_AND_OBJECTS_INHERIT,
			Trustee: windows.TRUSTEE{
				TrusteeForm:  windows.TRUSTEE_IS_SID,
				TrusteeType:  windows.TRUSTEE_IS_USER,
				TrusteeValue: windows.TrusteeValueFromSID(userSID),
			},
		},
	})
}

// --- Private Temp Directory Helpers ---

// MakePrivateTempDir returns t.TempDir() hardened with a protected owner-only NTFS DACL.
func MakePrivateTempDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	RestrictDirOwnerOnly(t, dir)
	return dir
}

// MakePrivateTempDirInWD creates a cleaned, owner-only temp directory inside os.Getwd()
// so tests exercising secretprotector key files avoid %TEMP% path-location blocking.
func MakePrivateTempDirInWD(t *testing.T, prefix string) string {
	t.Helper()
	wd, err := os.Getwd()
	if err != nil {
		t.Fatalf("os.Getwd: %v", err)
	}
	dir, err := os.MkdirTemp(wd, prefix)
	if err != nil {
		t.Fatalf("os.MkdirTemp: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	RestrictDirOwnerOnly(t, dir)
	return dir
}

// --- Permissive ACE Test Helpers ---

// GrantUsersReadACE replaces path's DACL to grant the current user full access and BUILTIN\Users read access.
func GrantUsersReadACE(t *testing.T, path string) {
	t.Helper()
	grantUserAndBuiltinUsers(t, path, windows.GENERIC_READ)
}

// GrantUsersWriteACE replaces path's DACL to grant the current user full access and BUILTIN\Users write access.
func GrantUsersWriteACE(t *testing.T, path string) {
	t.Helper()
	grantUserAndBuiltinUsers(t, path, windows.GENERIC_WRITE)
}

// grantUserAndBuiltinUsers replaces path's DACL with a protected DACL granting full
// access to the current user and the specified perms to BUILTIN\Users.
func grantUserAndBuiltinUsers(t *testing.T, path string, perms windows.ACCESS_MASK) {
	t.Helper()
	userSID := CurrentUserSID(t)
	usersSID, err := windows.CreateWellKnownSid(windows.WinBuiltinUsersSid)
	if err != nil {
		t.Fatalf("CreateWellKnownSid: %v", err)
	}
	SetProtectedDACL(t, path, []windows.EXPLICIT_ACCESS{
		{
			AccessPermissions: windows.GENERIC_ALL,
			AccessMode:        windows.GRANT_ACCESS,
			Trustee: windows.TRUSTEE{
				TrusteeForm:  windows.TRUSTEE_IS_SID,
				TrusteeType:  windows.TRUSTEE_IS_USER,
				TrusteeValue: windows.TrusteeValueFromSID(userSID),
			},
		},
		{
			AccessPermissions: perms,
			AccessMode:        windows.GRANT_ACCESS,
			Trustee: windows.TRUSTEE{
				TrusteeForm:  windows.TRUSTEE_IS_SID,
				TrusteeType:  windows.TRUSTEE_IS_GROUP,
				TrusteeValue: windows.TrusteeValueFromSID(usersSID),
			},
		},
	})
}

// --- Junction and Symlink Helpers ---

// MakeDirJunction creates an unprivileged NTFS directory junction at link pointing to target.
func MakeDirJunction(t *testing.T, target, link string) {
	t.Helper()
	// #nosec G204 -- test helper invoking cmd mklink /J on t.TempDir() paths
	if out, err := exec.Command("cmd", "/c", "mklink", "/J", link, target).CombinedOutput(); err != nil {
		t.Fatalf("mklink /J failed: %v (%s)", err, string(out))
	}
	t.Cleanup(func() { _ = os.Remove(link) })
}

// IsSymlinkPrivError reports whether err is ERROR_PRIVILEGE_NOT_HELD from an unprivileged os.Symlink.
func IsSymlinkPrivError(err error) bool {
	return errors.Is(err, windows.ERROR_PRIVILEGE_NOT_HELD)
}
