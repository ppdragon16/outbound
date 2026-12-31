package common

// CouldBeIP reports whether s could be a valid IPv4 or IPv6 literal so callers
// can skip netip.ParseAddr (and its boxed parseAddrError allocation) on normal
// domain names.
func CouldBeIP(s string) bool {
	if len(s) == 0 {
		return false
	}
	for i := range len(s) {
		if s[i] == ':' {
			return true
		}
	}
	for i := range len(s) {
		c := s[i]
		if (c < '0' || c > '9') && c != '.' {
			return false
		}
	}
	return true
}
