//go:build !windows

package elevate

func IsAdministrator() bool {
	return false
}
