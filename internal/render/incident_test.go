package render

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/galq5/kubecapybara/internal/analysis"
)

// All timeline sources must render in the same zone: agent/Kubernetes
// events are UTC while metric buckets were built from local time.Now().
func TestIncidentRendersOneTimezone(t *testing.T) {
	cet := time.FixedZone("CET", 3600)
	items := []analysis.TimelineItem{{Time: time.Date(2026, 12, 21, 17, 30, 0, 0, cet), Kind: "metric", Subject: "shop/api", Text: "HTTP p99 rose"}}
	var b bytes.Buffer
	Incident(&b, Style{}, items)
	if !strings.Contains(b.String(), "16:30:00") || strings.Contains(b.String(), "17:30:00") {
		t.Fatalf("timeline not rendered in UTC: %q", b.String())
	}
}
