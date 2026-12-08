package pcap

import (
	"encoding/binary"
	"errors"
	"io"
	"os"
	"sort"
)

// MaxStreamBytes bounds a reassembled stream returned to the UI.
const MaxStreamBytes = 4 << 20

// Chunk is a contiguous run of payload in one direction.
type Chunk struct {
	Dir  uint8   `json:"dir"` // 0 client→server, 1 server→client
	T    float64 `json:"t"`
	Pkt  int     `json:"pkt"`
	Data []byte  `json:"data"`
}

// Stream is a reassembled conversation.
type Stream struct {
	Flow      int     `json:"flow"`
	Chunks    []Chunk `json:"chunks"`
	BytesAB   int     `json:"bytes_ab"`
	BytesBA   int     `json:"bytes_ba"`
	Truncated bool    `json:"truncated"`
	Gaps      int     `json:"gaps"`
}

// readAt reads one frame's captured bytes from the capture file.
func readAt(f io.ReaderAt, p Pkt) ([]byte, error) {
	if p.CL < 0 || p.CL > maxBlock {
		return nil, errors.New("bad frame length")
	}
	b := make([]byte, p.CL)
	if _, err := f.ReadAt(b, p.O); err != nil && !errors.Is(err, io.EOF) {
		return nil, err
	}
	return b, nil
}

// Frame dissects one packet in detail.
func FrameDetail(path string, p Pkt) (*Decoded, []byte, error) {
	f, err := os.Open(path) //nolint:gosec // server-owned path
	if err != nil {
		return nil, nil, err
	}
	defer f.Close()
	b, err := readAt(f, p)
	if err != nil {
		return nil, nil, err
	}
	d := Decode(b, p.LT, true)
	// Prepend a frame layer like Wireshark's.
	fr := Layer{Name: "Frame " + itoa(p.I), Summary: itoa(p.L) + " bytes on wire, " + itoa(p.CL) + " bytes captured", Start: 0, End: len(b),
		Fields: []Field{
			{Name: "Arrival (relative)", Value: ftoa(p.T) + " s", Start: 0, End: 0},
			{Name: "Link type", Value: LinkName(p.LT), Start: 0, End: 0},
			{Name: "Protocol", Value: p.P, Start: 0, End: 0},
		}}
	d.Layers = append([]Layer{fr}, d.Layers...)
	return d, b, nil
}

// FollowTCP reassembles a TCP (or concatenates a UDP) conversation in order,
// dropping retransmitted bytes.
func FollowTCP(path string, flow *Flow, pkts []Pkt) (*Stream, error) {
	f, err := os.Open(path) //nolint:gosec // server-owned path
	if err != nil {
		return nil, err
	}
	defer f.Close()
	st := &Stream{Flow: flow.ID, Chunks: []Chunk{}}
	var next [2]uint32
	var have [2]bool
	total := 0
	for _, p := range pkts {
		if p.F != flow.ID || p.PL == 0 {
			continue
		}
		b, err := readAt(f, p)
		if err != nil {
			return nil, err
		}
		d := Decode(b, p.LT, false)
		pay := d.Payload
		if len(pay) == 0 {
			continue
		}
		dir := p.Dir
		if d.TCP != nil {
			seq := d.TCP.Seq
			if have[dir] {
				diff := int32(seq - next[dir])
				if diff < 0 { // overlap / retransmission: drop what we already have
					skip := int(-diff)
					if skip >= len(pay) {
						continue
					}
					pay = pay[skip:]
					seq += uint32(skip)
				} else if diff > 0 {
					st.Gaps++ // missing bytes (not captured)
				}
			}
			next[dir], have[dir] = seq+uint32(len(pay)), true
		}
		if total+len(pay) > MaxStreamBytes {
			pay = pay[:MaxStreamBytes-total]
			st.Truncated = true
		}
		total += len(pay)
		if dir == 0 {
			st.BytesAB += len(pay)
		} else {
			st.BytesBA += len(pay)
		}
		if n := len(st.Chunks); n > 0 && st.Chunks[n-1].Dir == dir {
			st.Chunks[n-1].Data = append(st.Chunks[n-1].Data, pay...)
		} else {
			cp := make([]byte, len(pay))
			copy(cp, pay)
			st.Chunks = append(st.Chunks, Chunk{Dir: dir, T: p.T, Pkt: p.I, Data: cp})
		}
		if st.Truncated {
			break
		}
	}
	return st, nil
}

// WritePcap writes the selected packets as a classic pcap file. All packets
// must share a link type; the first one's is used.
func WritePcap(w io.Writer, path string, pkts []Pkt, startNS int64) error {
	f, err := os.Open(path) //nolint:gosec // server-owned path
	if err != nil {
		return err
	}
	defer f.Close()
	sort.Slice(pkts, func(i, j int) bool { return pkts[i].I < pkts[j].I })
	link := uint32(1)
	if len(pkts) > 0 {
		link = pkts[0].LT
	}
	hdr := make([]byte, 24)
	binary.LittleEndian.PutUint32(hdr[0:], 0xa1b23c4d) // nanosecond pcap
	binary.LittleEndian.PutUint16(hdr[4:], 2)
	binary.LittleEndian.PutUint16(hdr[6:], 4)
	binary.LittleEndian.PutUint32(hdr[16:], 262144)
	binary.LittleEndian.PutUint32(hdr[20:], link)
	if _, err := w.Write(hdr); err != nil {
		return err
	}
	rec := make([]byte, 16)
	for _, p := range pkts {
		b, err := readAt(f, p)
		if err != nil {
			return err
		}
		ts := startNS + int64(p.T*1e9)
		binary.LittleEndian.PutUint32(rec[0:], uint32(ts/1e9))
		binary.LittleEndian.PutUint32(rec[4:], uint32(ts%1e9))
		binary.LittleEndian.PutUint32(rec[8:], uint32(len(b)))
		binary.LittleEndian.PutUint32(rec[12:], uint32(p.L))
		if _, err := w.Write(rec); err != nil {
			return err
		}
		if _, err := w.Write(b); err != nil {
			return err
		}
	}
	return nil
}
