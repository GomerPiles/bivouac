//go:build unix

package vm

import "syscall"

// bootOpenFlags keeps a swapped-in link or FIFO from being followed or
// blocking verification.
const bootOpenFlags = syscall.O_NOFOLLOW | syscall.O_NONBLOCK
