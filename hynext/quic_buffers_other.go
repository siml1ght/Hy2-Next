//go:build !linux

package hynext

import "net"

// On other platforms rely on SetReadBuffer and SetWriteBuffer errors.
func checkQUICBuffers(*net.UDPConn, int) {}
