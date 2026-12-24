package hynext

import (
	"log"
	"net"
	"sync"
	"syscall"
)

var bufferWarning sync.Once

// Linux may silently clamp both requests. getsockopt includes the kernel's
// bookkeeping allowance (twice the requested SO_RCVBUF/SO_SNDBUF value).
func checkQUICBuffers(conn *net.UDPConn, requested int) {
	raw, err := conn.SyscallConn()
	var recv, send int
	if err == nil {
		var readErr error
		err = raw.Control(func(fd uintptr) {
			recv, readErr = syscall.GetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_RCVBUF)
			if readErr == nil {
				send, readErr = syscall.GetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_SNDBUF)
			}
		})
		if err == nil {
			err = readErr
		}
	}
	if err != nil {
		bufferWarning.Do(func() { log.Printf("hynext: cannot verify QUIC socket buffers: %v", err) })
	} else if recv < 2*requested || send < 2*requested {
		bufferWarning.Do(func() {
			log.Printf("hynext: Linux limited QUIC socket buffers (requested %d each, receive %d, send %d bytes)", requested, recv/2, send/2)
		})
	}
}
