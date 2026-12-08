package pcap

import (
	"net"
	"os"
	"testing"
	"time"

	"github.com/google/uuid"
)

// TestLiveLoopback captures loopback traffic when this host allows it
// (CAP_NET_RAW, or dumpcap/tcpdump with capture permission); skipped otherwise.
func TestLiveLoopback(t *testing.T) {
	if os.Getenv("WSW_TEST_LIVE") == "" {
		t.Skip("set WSW_TEST_LIVE=1 to sniff the loopback interface")
	}
	s := NewService(nil, t.TempDir())
	lo := ""
	for _, it := range listIfaces() {
		if it.Loopback {
			lo = it.Name
		}
	}
	if v := os.Getenv("WSW_TEST_LIVE_IFACE"); v != "" {
		lo = v
	}
	info, err := s.StartLive(uuid.New(), LiveOptions{Iface: lo, Filter: os.Getenv("WSW_TEST_LIVE_FILTER")})
	if err != nil {
		t.Skip("no capture permission: ", err)
	}
	t.Log("backend:", info.Backend, info.Link)
	ln, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	c, _ := net.Dial("udp", ln.LocalAddr().String())
	for i := 0; i < 20; i++ {
		_, _ = c.Write([]byte("hello live capture"))
		time.Sleep(20 * time.Millisecond)
	}
	time.Sleep(300 * time.Millisecond)
	v, err := s.GetLive(info.ID, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	udp := 0
	for _, p := range v.Tail {
		if p.P == "UDP" && p.Src == "127.0.0.1" {
			udp++
		}
	}
	if udp < 20 {
		t.Fatalf("saw %d of 20 UDP datagrams (packets=%d)", udp, v.Packets)
	}
	if udp > 20 {
		t.Fatalf("duplicates: saw %d UDP datagrams", udp)
	}
	if err := s.DiscardLive(info.ID); err != nil {
		t.Fatal(err)
	}
}
