//go:build unix

package mlog

import "syscall"

// Refuse symlinks in the open itself. O_NONBLOCK also avoids waiting for a
// peer if the path is a FIFO, before the descriptor can be checked with Stat.
const rotationOpenFlags = syscall.O_NOFOLLOW | syscall.O_NONBLOCK | syscall.O_NOCTTY
