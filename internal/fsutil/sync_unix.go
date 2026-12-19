//go:build !windows

package fsutil

import (
	"errors"
	"os"
	"syscall"
)

func syncDir(root *os.Root, dirRel string) error {
	d, err := root.Open(dirRel)
	if err != nil {
		return err
	}
	defer func() { _ = d.Close() }()
	if err := d.Sync(); err != nil {
		if errors.Is(err, syscall.EINVAL) || errors.Is(err, syscall.ENOTSUP) || errors.Is(err, syscall.EROFS) {
			return nil
		}
		return err
	}
	return nil
}
