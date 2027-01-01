//go:build linux

package main

import (
	"errors"

	"golang.org/x/sys/unix"
)

// waitForGroupLeaderExit observes child exit without reaping the group leader
// so its PID cannot be reused while we stop background children and release pipes.
func waitForGroupLeaderExit(pid int) error {
	var info unix.Siginfo
	for {
		err := unix.Waitid(unix.P_PID, pid, &info, unix.WEXITED|unix.WNOWAIT, nil)
		if !errors.Is(err, unix.EINTR) {
			return err
		}
	}
}
