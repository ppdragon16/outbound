/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2024, daeuniverse Organization <dae@v2raya.org>
 */

package common

import (
	"context"
	"fmt"
	"net"
	"strconv"
)

// preferredIPAddr returns the preferred address from addrs: IPv4 first, then
// IPv6. IPv6-only hosts fall back to the first IPv6 address. Returns nil when
// addrs is empty.
func preferredIPAddr(addrs []net.IPAddr) *net.IPAddr {
	if len(addrs) == 0 {
		return nil
	}
	for i := range addrs {
		if addrs[i].IP.To4() != nil {
			return &addrs[i]
		}
	}
	return &addrs[0]
}

// ResolveUDPAddrContext resolves address (host:port) while honoring ctx, so a
// datapath caller can bound one resolution attempt instead of hanging its read
// loop on the process resolver.
func ResolveUDPAddrContext(ctx context.Context, address string) (*net.UDPAddr, error) {
	host, _port, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	port, err := strconv.ParseUint(_port, 10, 16)
	if err != nil {
		return nil, fmt.Errorf("invalid port: %v", _port)
	}
	addrs, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	if err != nil {
		return nil, err
	}
	addr := preferredIPAddr(addrs)
	if addr == nil {
		return nil, fmt.Errorf("no IP address found for %s", host)
	}
	return &net.UDPAddr{
		IP:   addr.IP,
		Zone: addr.Zone,
		Port: int(port),
	}, nil
}
