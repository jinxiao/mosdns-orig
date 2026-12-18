package mlog

import "syscall"

// Open the reparse point itself so the descriptor check rejects symlinks.
const rotationOpenFlags = syscall.FILE_FLAG_OPEN_REPARSE_POINT
