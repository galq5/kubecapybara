package agent

import (
	"encoding/binary"
	"net"
	"testing"
	"time"

	"github.com/galq5/kubecapybara/internal/model"
)

// TestLiveJitter sends RTP streams that have no jitter but look as if they
// had, and one that had some a while ago.
func TestLiveJitter(t *testing.T) {
	a := liveAgent(t)
	a.cfg.SIPPorts = []uint16{5060}
	c := &voipCollector{}
	if err := c.Start(a); err != nil {
		t.Skipf("cannot trace on this kernel: %v", err)
	}
	defer c.Close()
	srv, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 20100})
	if err != nil {
		t.Skip(err)
	}
	defer srv.Close()
	conn, err := net.DialUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 20102}, srv.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Skip(err)
	}
	defer conn.Close()

	type stream struct {
		ssrc, ts uint32
		seq      uint16
		pt       byte
	}
	send := func(s *stream, step uint32) {
		b := binary.BigEndian.AppendUint16([]byte{0x80, s.pt}, s.seq)
		b = binary.BigEndian.AppendUint32(b, s.ts)
		b = binary.BigEndian.AppendUint32(b, s.ssrc)
		if _, err := conn.Write(append(b, make([]byte, 160)...)); err != nil {
			t.Fatal(err)
		}
		s.seq++
		s.ts += step
	}
	key, video, spike := &stream{ssrc: 1, pt: 0}, &stream{ssrc: 2, pt: 97}, &stream{ssrc: 3, pt: 8}
	collect := func() map[uint32]*model.RTPStream {
		w := NewWindow(time.Now(), time.Now())
		c.Collect(w)
		out := map[uint32]*model.RTPStream{}
		for _, e := range w.Entities {
			if e.RTP == nil {
				continue
			}
			for _, s := range e.RTP.Streams {
				if s.Dir == "in" {
					out[s.SSRC] = s
				}
			}
		}
		return out
	}
	for i := 0; i < 30; i++ {
		step := uint32(160) // 20ms at 8000 Hz
		if i >= 10 && i < 20 {
			step = 0 // a key is pressed for 200ms
			if i == 19 {
				step = 1600
			}
		}
		send(key, step)
		send(video, 1800) // 90 kHz, which is not known
		time.Sleep(20 * time.Millisecond)
	}
	for i := 0; i < 8; i++ {
		send(spike, 16)
		time.Sleep(40 * time.Millisecond)
	}
	first := collect()
	if len(first) != 3 {
		t.Skipf("streams not seen (tracing unavailable in this environment): %v", first)
	}
	if v := first[2]; v.JitterUs != 0 || v.JitterMaxUs != 0 {
		t.Errorf("unknown clock rate: %+v", v)
	}
	if k := first[1]; k.JitterMaxUs > 4000 {
		t.Errorf("a pressed key: %+v", k)
	}
	var last map[uint32]*model.RTPStream
	for n := 0; n < 2; n++ {
		for i := 0; i < 60; i++ {
			send(spike, 16)
			time.Sleep(2 * time.Millisecond)
		}
		last = collect()
	}
	if f, l := first[3], last[3]; l == nil || f.JitterMaxUs < 2000 || l.JitterMaxUs > f.JitterMaxUs/2 {
		t.Errorf("maximum of the first interval %+v, of the last %+v", f, l)
	}
}
