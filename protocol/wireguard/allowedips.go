package wireguard

import (
	"net/netip"
	"sync"
)

type allowedEntry struct {
	prefix netip.Prefix
	peer   *Peer
}

// AllowedIPs performs longest-prefix-match routing for IPv4 and IPv6 prefixes.
type AllowedIPs struct {
	mu sync.RWMutex
	v4 []allowedEntry
	v6 []allowedEntry
}

func NewAllowedIPs() *AllowedIPs {
	return &AllowedIPs{}
}

func (a *AllowedIPs) Insert(prefix netip.Prefix, peer *Peer) {
	if !prefix.IsValid() || peer == nil {
		return
	}
	p := prefix.Masked()
	if p.Addr().Is4In6() {
		p = netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96)
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if p.Addr().Is4() {
		insertEntry(&a.v4, allowedEntry{prefix: p, peer: peer})
	} else {
		insertEntry(&a.v6, allowedEntry{prefix: p, peer: peer})
	}
}

func insertEntry(list *[]allowedEntry, entry allowedEntry) {
	for i := range *list {
		if (*list)[i].prefix == entry.prefix {
			(*list)[i].peer = entry.peer
			return
		}
	}
	// Keep sorted descending by prefix length so first match is longest prefix.
	bits := entry.prefix.Bits()
	idx := len(*list)
	for i := range *list {
		if bits > (*list)[i].prefix.Bits() {
			idx = i
			break
		}
	}
	*list = append(*list, allowedEntry{})
	copy((*list)[idx+1:], (*list)[idx:])
	(*list)[idx] = entry
}

// Lookup returns the Peer matching the longest prefix containing addr.
func (a *AllowedIPs) Lookup(addr netip.Addr) *Peer {
	if !addr.IsValid() {
		return nil
	}
	addr = addr.Unmap()
	a.mu.RLock()
	defer a.mu.RUnlock()
	list := a.v6
	if addr.Is4() {
		list = a.v4
	}
	for i := range list {
		if list[i].prefix.Contains(addr) {
			return list[i].peer
		}
	}
	return nil
}
