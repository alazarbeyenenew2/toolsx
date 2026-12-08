// Package pcap parses packet captures (classic libpcap and pcapng) in pure Go,
// dissects the common protocol stack, and builds a traffic analysis: hosts,
// conversations, application records (DNS, HTTP, TLS) and automatic findings.
// Nothing in a capture is executed; files are only read as data.
package pcap

import (
	"bufio"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
)

var (
	ErrFormat    = errors.New("not a pcap or pcapng file")
	ErrTruncated = errors.New("capture is truncated")
)

// maxBlock bounds one pcapng block / pcap record so a corrupt length cannot
// make us allocate gigabytes.
const maxBlock = 16 << 20

// Frame is one captured packet as read from the file.
type Frame struct {
	TS      int64  // unix nanoseconds
	Data    []byte // captured bytes
	OrigLen int    // length on the wire
	Link    uint32 // link-layer type (DLT)
	Offset  int64  // file offset of Data
}

// Reader yields frames from a capture stream.
type Reader struct {
	r      *bufio.Reader
	pos    int64
	format string

	// classic pcap
	order   binary.ByteOrder
	nano    bool
	link    uint32
	classic bool

	// pcapng
	ifaces []ngIface
}

type ngIface struct {
	link uint32
	// timestamp units per second
	tsPerSec uint64
}

// Format returns "pcap" or "pcapng".
func (r *Reader) Format() string { return r.format }

// NewReader detects the format and reads the file header.
func NewReader(src io.Reader) (*Reader, error) {
	r := &Reader{r: bufio.NewReaderSize(src, 1<<20)}
	magic, err := r.r.Peek(4)
	if err != nil {
		return nil, ErrFormat
	}
	switch {
	case binary.BigEndian.Uint32(magic) == 0x0A0D0D0A:
		r.format = "pcapng"
		return r, nil
	default:
		hdr := make([]byte, 24)
		if _, err := io.ReadFull(r.r, hdr); err != nil {
			return nil, ErrFormat
		}
		r.pos = 24
		le := binary.LittleEndian.Uint32(hdr)
		be := binary.BigEndian.Uint32(hdr)
		switch {
		case le == 0xa1b2c3d4:
			r.order = binary.LittleEndian
		case le == 0xa1b23c4d:
			r.order, r.nano = binary.LittleEndian, true
		case be == 0xa1b2c3d4:
			r.order = binary.BigEndian
		case be == 0xa1b23c4d:
			r.order, r.nano = binary.BigEndian, true
		default:
			return nil, ErrFormat
		}
		r.classic = true
		r.format = "pcap"
		r.link = r.order.Uint32(hdr[20:24]) & 0x0FFFFFFF
		return r, nil
	}
}

// Next returns the next frame or io.EOF.
func (r *Reader) Next() (Frame, error) {
	if r.classic {
		return r.nextClassic()
	}
	return r.nextNG()
}

func (r *Reader) read(n int) ([]byte, error) {
	b := make([]byte, n)
	if _, err := io.ReadFull(r.r, b); err != nil {
		if errors.Is(err, io.EOF) {
			return nil, io.EOF
		}
		return nil, ErrTruncated
	}
	r.pos += int64(n)
	return b, nil
}

func (r *Reader) nextClassic() (Frame, error) {
	h, err := r.read(16)
	if err != nil {
		return Frame{}, err
	}
	sec := int64(r.order.Uint32(h[0:4]))
	sub := int64(r.order.Uint32(h[4:8]))
	incl := r.order.Uint32(h[8:12])
	orig := r.order.Uint32(h[12:16])
	if incl > maxBlock {
		return Frame{}, fmt.Errorf("%w: record length %d", ErrTruncated, incl)
	}
	off := r.pos
	data, err := r.read(int(incl))
	if err != nil {
		return Frame{}, ErrTruncated
	}
	ts := sec * 1e9
	if r.nano {
		ts += sub
	} else {
		ts += sub * 1e3
	}
	return Frame{TS: ts, Data: data, OrigLen: int(orig), Link: r.link, Offset: off}, nil
}

func (r *Reader) nextNG() (Frame, error) {
	for {
		start := r.pos
		h, err := r.read(8)
		if err != nil {
			return Frame{}, err
		}
		btype := binary.BigEndian.Uint32(h[0:4])
		if btype == 0x0A0D0D0A {
			// Section header: the byte-order magic decides endianness.
			bom, err := r.read(4)
			if err != nil {
				return Frame{}, ErrTruncated
			}
			switch {
			case binary.LittleEndian.Uint32(bom) == 0x1A2B3C4D:
				r.order = binary.LittleEndian
			case binary.BigEndian.Uint32(bom) == 0x1A2B3C4D:
				r.order = binary.BigEndian
			default:
				return Frame{}, ErrFormat
			}
			total := r.order.Uint32(h[4:8])
			if total < 28 || total > maxBlock {
				return Frame{}, ErrFormat
			}
			if _, err := r.read(int(total) - 12); err != nil {
				return Frame{}, ErrTruncated
			}
			r.ifaces = r.ifaces[:0] // interfaces are per section
			continue
		}
		if r.order == nil {
			return Frame{}, ErrFormat
		}
		btype = r.order.Uint32(h[0:4])
		total := r.order.Uint32(h[4:8])
		if total < 12 || total > maxBlock || total%4 != 0 {
			return Frame{}, fmt.Errorf("%w: bad block length %d", ErrTruncated, total)
		}
		bodyOff := r.pos
		body, err := r.read(int(total) - 8)
		if err != nil {
			return Frame{}, ErrTruncated
		}
		body = body[:len(body)-4] // trailing length
		switch btype {
		case 1: // Interface Description Block
			if len(body) < 8 {
				continue
			}
			iface := ngIface{link: uint32(r.order.Uint16(body[0:2])), tsPerSec: 1e6}
			parseOptions(r.order, body[8:], func(code uint16, val []byte) {
				if code == 9 && len(val) >= 1 { // if_tsresol
					v := val[0]
					if v&0x80 == 0 {
						iface.tsPerSec = pow(10, uint64(v))
					} else {
						iface.tsPerSec = 1 << (v & 0x7f)
					}
				}
			})
			r.ifaces = append(r.ifaces, iface)
		case 6: // Enhanced Packet Block
			if len(body) < 20 {
				continue
			}
			ifid := r.order.Uint32(body[0:4])
			ts := uint64(r.order.Uint32(body[4:8]))<<32 | uint64(r.order.Uint32(body[8:12]))
			capLen := int(r.order.Uint32(body[12:16]))
			orig := int(r.order.Uint32(body[16:20]))
			if capLen > len(body)-20 {
				capLen = len(body) - 20
			}
			iface := r.iface(ifid)
			return Frame{TS: scaleTS(ts, iface.tsPerSec), Data: body[20 : 20+capLen], OrigLen: orig, Link: iface.link, Offset: bodyOff + 20}, nil
		case 3: // Simple Packet Block (interface 0, no timestamp)
			if len(body) < 4 {
				continue
			}
			orig := int(r.order.Uint32(body[0:4]))
			capLen := orig
			if capLen > len(body)-4 {
				capLen = len(body) - 4
			}
			return Frame{Data: body[4 : 4+capLen], OrigLen: orig, Link: r.iface(0).link, Offset: bodyOff + 4}, nil
		case 2: // obsolete Packet Block
			if len(body) < 20 {
				continue
			}
			ifid := uint32(r.order.Uint16(body[0:2]))
			ts := uint64(r.order.Uint32(body[4:8]))<<32 | uint64(r.order.Uint32(body[8:12]))
			capLen := int(r.order.Uint32(body[12:16]))
			orig := int(r.order.Uint32(body[16:20]))
			if capLen > len(body)-20 {
				capLen = len(body) - 20
			}
			iface := r.iface(ifid)
			return Frame{TS: scaleTS(ts, iface.tsPerSec), Data: body[20 : 20+capLen], OrigLen: orig, Link: iface.link, Offset: bodyOff + 20}, nil
		default:
			_ = start // name resolution, statistics, custom blocks: skipped
		}
	}
}

func (r *Reader) iface(id uint32) ngIface {
	if int(id) < len(r.ifaces) {
		return r.ifaces[id]
	}
	return ngIface{link: 1, tsPerSec: 1e6}
}

func parseOptions(order binary.ByteOrder, b []byte, fn func(code uint16, val []byte)) {
	for len(b) >= 4 {
		code := order.Uint16(b[0:2])
		l := int(order.Uint16(b[2:4]))
		if code == 0 || 4+l > len(b) {
			return
		}
		fn(code, b[4:4+l])
		adv := 4 + (l+3)&^3
		if adv > len(b) {
			return
		}
		b = b[adv:]
	}
}

func pow(b, e uint64) uint64 {
	out := uint64(1)
	for i := uint64(0); i < e; i++ {
		out *= b
	}
	return out
}

func scaleTS(ts, perSec uint64) int64 {
	if perSec == 0 {
		perSec = 1e6
	}
	sec := ts / perSec
	frac := ts % perSec
	return int64(sec)*1e9 + int64(frac*1e9/perSec)
}

// LinkName names a DLT link-layer type.
func LinkName(link uint32) string {
	switch link {
	case 0:
		return "BSD loopback"
	case 1:
		return "Ethernet"
	case 12, 14, 101:
		return "Raw IP"
	case 105:
		return "IEEE 802.11"
	case 108:
		return "OpenBSD loopback"
	case 113:
		return "Linux cooked (SLL)"
	case 127:
		return "802.11 radiotap"
	case 228:
		return "Raw IPv4"
	case 229:
		return "Raw IPv6"
	case 276:
		return "Linux cooked v2 (SLL2)"
	}
	return fmt.Sprintf("DLT %d", link)
}
