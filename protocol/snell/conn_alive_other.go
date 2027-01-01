//go:build !unix

package snell

import "net"

func isIdleConnAlive(net.Conn) bool {
	return true
}
