//go:build windows

package fsutil

import "os"

func syncDir(_ *os.Root, _ string) error {
	return nil
}
