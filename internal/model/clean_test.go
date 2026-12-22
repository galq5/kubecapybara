package model

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestCleanText(t *testing.T) {
	for in, want := range map[string]string{
		"GET /żółć":                "GET /żółć",
		"a\x1b]52;c;eA==\x07b":     `a\x1b]52;c;eA==\x07b`,
		"sh -c \"a\n\tb\"":         `sh -c "a  b"`,
		"\u009b2J":                 `\x9b2J`,
		"evil\u202egnp.exe":        `evil\u202egnp.exe`,
		"bad\xffutf8":              "bad\ufffdutf8",
		"tab\tand 日本語 and emoji 🦫": "tab and 日本語 and emoji 🦫",
	} {
		if got := CleanText(in); got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
}

func TestSnapshotCleanCoversObservedText(t *testing.T) {
	const x = "\x1b[2J"
	s := &Snapshot{DNSNames: map[string]string{"1.2.3.4": x},
		Events: []Event{{Message: x, Comm: x, Fields: map[string]string{"args": x}}}, Listens: []Listen{{Comm: x}},
		Crashes: []CrashReport{{Reason: x, Events: []Event{{Message: x}}}}, Startups: []Startup{{Events: []Event{{Message: x}}}},
		Entities: map[string]*EntityStats{"pod:a": {
			HTTP:  map[string]*HTTPEndpoint{"k" + x: {Path: x, Method: x, Count: 1}, `k\x1b[2J`: {Count: 2}},
			DNS:   &DNSStats{Names: map[string]*DNSName{x: {Count: 1}}, RCodes: map[string]uint64{x: 1}},
			DB:    map[string]*DBQuery{x: {Query: x, ErrorKinds: map[string]uint64{x: 1}}},
			Files: map[string]*FileStats{x: {Path: x}},
			SIP:   &SIPStats{UserAgent: x, Methods: map[string]*SIPMethod{x: {Method: x}}},
			RTP:   &RTPStats{Streams: []*RTPStream{{Codec: x}}}}}}
	s.Clean()
	b, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), `\u001b`) {
		t.Fatalf("escape sequence left: %s", b)
	}
	if h := s.Entities["pod:a"].HTTP; len(h) != 1 || h[`k\x1b[2J`].Count != 3 {
		t.Fatalf("entries with the same clean key not merged: %v", h)
	}
}

// A crash loop leaves a container behind per restart.
func TestContainersAreBounded(t *testing.T) {
	r := &Resources{}
	for i := 0; i < 3*MaxContainers; i++ {
		r.Merge(&Resources{Containers: map[string]*ContainerRes{strings.Repeat("x", i+1): {Periods: 1}}})
	}
	if len(r.Containers) != MaxContainers {
		t.Fatalf("%d containers kept", len(r.Containers))
	}
}
