package model

import (
	"net/netip"
	"strings"
)

// IPOwners returns the pods (UID) whose sockets had an address, "" when it
// was more than one: addresses are used again, sockets know whose they are.
func IPOwners(snaps []*Snapshot) map[string]string {
	owners := map[string]string{}
	for _, s := range snaps {
		for _, p := range s.Pairs {
			uid, ok := strings.CutPrefix(p.Owner, "pod:")
			if !ok {
				continue
			}
			ip := p.Server
			if p.Side == "client" {
				ip = p.Client
			}
			if a, err := netip.ParseAddr(ip); err != nil || a.IsLoopback() { // every pod has it
				continue
			}
			if cur, ok := owners[ip]; ok && cur != uid {
				uid = ""
			}
			owners[ip] = uid
		}
	}
	return owners
}
