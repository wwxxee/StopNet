//go:build windows

package elevate

import "golang.org/x/sys/windows"

func IsAdministrator() bool {
	adminSID, err := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid)
	if err != nil {
		return false
	}

	token := windows.Token(0)
	member, err := token.IsMember(adminSID)
	if err != nil {
		return false
	}
	return member
}
