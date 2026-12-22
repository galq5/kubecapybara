package model

import (
	"fmt"
	"strings"
	"unicode/utf8"
)

// unsafeRune reports runes that act on a terminal or disguise text instead
// of being shown: control characters (escape sequences start with one) and
// the bidirectional overrides.
func unsafeRune(r rune) bool {
	return r < 0x20 || (r >= 0x7f && r <= 0x9f) || r == '\u2028' || r == '\u2029' ||
		(r >= '\u202a' && r <= '\u202e') || (r >= '\u2066' && r <= '\u2069')
}

// CleanText makes observed text safe to print. HTTP paths, DNS names, SQL
// and command lines are whatever a workload, or somebody sending it
// requests, made them: printed raw, an escape sequence in one of them could
// clear the reader's screen or write to their clipboard. White space
// becomes a space, other control characters are spelled out (\x1b).
func CleanText(s string) string {
	if strings.IndexFunc(s, unsafeRune) < 0 && utf8.ValidString(s) {
		return s
	}
	var b strings.Builder
	for _, r := range s { // invalid UTF-8 comes out as U+FFFD
		switch {
		case r == '\n' || r == '\r' || r == '\t':
			b.WriteByte(' ')
		case unsafeRune(r) && r <= 0xff:
			fmt.Fprintf(&b, `\x%02x`, r)
		case unsafeRune(r):
			fmt.Fprintf(&b, `\u%04x`, r)
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

func cleanStrings(ps ...*string) {
	for _, p := range ps {
		if c := CleanText(*p); c != *p {
			*p = c
		}
	}
}

// cleanKeys cleans the keys of a map. Two keys that end up the same are
// kept apart by merge.
func cleanKeys[V any](m map[string]V, merge func(a, b V) V) {
	var bad []string
	for k := range m {
		if CleanText(k) != k {
			bad = append(bad, k)
		}
	}
	for _, k := range bad {
		v, c := m[k], CleanText(k)
		delete(m, k)
		if old, ok := m[c]; ok {
			v = merge(old, v)
		}
		m[c] = v
	}
}

func sumCounts(a, b uint64) uint64 { return a + b }

func cleanEvents(evs []Event) {
	for i := range evs {
		e := &evs[i]
		cleanStrings(&e.Comm, &e.Message)
		for k, v := range e.Fields {
			if c := CleanText(v); c != v {
				e.Fields[k] = c
			}
		}
	}
}

// Clean makes all observed text of a snapshot safe to print (CleanText).
// Clients call it on what they receive, before anything is shown.
func (s *Snapshot) Clean() {
	cleanStrings(&s.Node, &s.Version)
	for k, v := range s.Collectors {
		s.Collectors[k] = CleanText(v)
	}
	for ip, n := range s.DNSNames {
		if c := CleanText(n); c != n {
			s.DNSNames[ip] = c
		}
	}
	for _, e := range s.Entities {
		e.clean()
	}
	cleanEvents(s.Events)
	for i := range s.Listens {
		cleanStrings(&s.Listens[i].Comm)
	}
	for i := range s.Crashes {
		cleanStrings(&s.Crashes[i].Reason)
		cleanEvents(s.Crashes[i].Events)
	}
	for i := range s.Startups {
		cleanEvents(s.Startups[i].Events)
	}
}

func (e *EntityStats) clean() {
	for _, d := range []*DNSStats{e.DNS, e.DNSServer} {
		if d == nil {
			continue
		}
		cleanKeys(d.RCodes, sumCounts)
		cleanKeys(d.Names, func(a, b *DNSName) *DNSName {
			a.Count += b.Count
			a.NXDomain += b.NXDomain
			a.Errors += b.Errors
			a.Timeouts += b.Timeouts
			a.LatSumUs += b.LatSumUs
			a.Answered += b.Answered
			return a
		})
	}
	for _, h := range e.HTTP {
		cleanStrings(&h.Method, &h.Path)
	}
	cleanKeys(e.HTTP, func(a, b *HTTPEndpoint) *HTTPEndpoint { a.Merge(b); return a })
	for _, q := range e.DB {
		cleanStrings(&q.Proto, &q.Query)
		cleanKeys(q.ErrorKinds, sumCounts)
	}
	cleanKeys(e.DB, func(a, b *DBQuery) *DBQuery { a.Merge(b); return a })
	for _, f := range e.Files {
		cleanStrings(&f.Path, &f.FSType)
	}
	cleanKeys(e.Files, func(a, b *FileStats) *FileStats { a.Merge(b); return a })
	if e.SIP != nil {
		cleanStrings(&e.SIP.UserAgent)
		for _, m := range e.SIP.Methods {
			cleanStrings(&m.Method, &m.Role)
			cleanKeys(m.Codes, sumCounts)
		}
		cleanKeys(e.SIP.Methods, func(a, b *SIPMethod) *SIPMethod { a.Merge(b); return a })
	}
	if e.RTP != nil {
		for _, st := range e.RTP.Streams {
			cleanStrings(&st.Codec, &st.Peer)
		}
	}
}

// Clean makes the symbol and process names of a profile safe to print.
func (p *Profile) Clean() {
	for i := range p.Stacks {
		cleanStrings(&p.Stacks[i].Comm)
		for j := range p.Stacks[i].Frames {
			cleanStrings(&p.Stacks[i].Frames[j])
		}
	}
}
