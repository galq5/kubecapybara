package main

import "testing"

func TestHeapLimit(t *testing.T) {
	for _, c := range []struct {
		env, limit string
		want       int64
	}{
		{"", "536870912", 375809639}, // 512Mi: 30% are left for BPF maps
		{"", "314572800", 180355072}, // 300Mi: 128MiB
		{"", "134217728", 33554432},  // 128Mi: more than nothing for the heap
		{"300MiB", "536870912", 0},
		{"", "", 0},
		{"", "512Mi", 0},
		{"", "0", 0},
	} {
		if got := heapLimit(c.env, c.limit); got != c.want {
			t.Errorf("heapLimit(%q, %q) = %d, want %d", c.env, c.limit, got, c.want)
		}
	}
}
