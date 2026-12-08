//go:build linux

package pcap

import (
	"encoding/binary"
	"errors"
	"io"
	"net"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

func htons(v uint16) uint16 { return v<<8 | v>>8 }

// afPacket captures with a Linux AF_PACKET socket. Ethernet and loopback
// interfaces are captured raw (DLT_EN10MB); "any" and non-Ethernet devices
// (tun, ppp, wireguard…) use cooked mode with a Linux SLL header (DLT 113),
// like libpcap does.
type afPacket struct {
	fd     int
	cooked bool
	link   uint32
	loIdx  int
	buf    []byte
	stop   atomic.Bool
	once   sync.Once
}

func nativeProbe() error {
	fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_RAW|unix.SOCK_CLOEXEC, int(htons(unix.ETH_P_ALL)))
	if err != nil {
		return err
	}
	return unix.Close(fd)
}

func arphrd(iface string) int {
	b, err := os.ReadFile("/sys/class/net/" + iface + "/type") //nolint:gosec // validated interface name
	if err != nil {
		return -1
	}
	n, err := strconv.Atoi(strings.TrimSpace(string(b)))
	if err != nil {
		return -1
	}
	return n
}

func openNative(iface string, promisc bool) (source, error) {
	a := &afPacket{cooked: true, link: 113, buf: make([]byte, liveSnap)}
	idx := 0
	if iface != "any" {
		if strings.ContainsAny(iface, "/\x00") {
			return nil, ErrLiveInvalid
		}
		it, err := net.InterfaceByName(iface)
		if err != nil {
			return nil, err
		}
		idx = it.Index
		if t := arphrd(iface); t == unix.ARPHRD_ETHER || t == unix.ARPHRD_LOOPBACK {
			a.cooked, a.link = false, 1
		}
	}
	if ifs, err := net.Interfaces(); err == nil {
		for _, it := range ifs {
			if it.Flags&net.FlagLoopback != 0 {
				a.loIdx = it.Index
				break
			}
		}
	}
	typ := unix.SOCK_DGRAM
	if !a.cooked {
		typ = unix.SOCK_RAW
	}
	fd, err := unix.Socket(unix.AF_PACKET, typ|unix.SOCK_CLOEXEC, int(htons(unix.ETH_P_ALL)))
	if err != nil {
		return nil, err
	}
	fail := func(err error) (source, error) { _ = unix.Close(fd); return nil, err }
	if err := unix.Bind(fd, &unix.SockaddrLinklayer{Protocol: htons(unix.ETH_P_ALL), Ifindex: idx}); err != nil {
		return fail(err)
	}
	_ = unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_RCVBUF, 8<<20)
	if err := unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &unix.Timeval{Usec: 200_000}); err != nil {
		return fail(err)
	}
	if promisc && idx > 0 {
		mreq := unix.PacketMreq{Ifindex: int32(idx), Type: unix.PACKET_MR_PROMISC} //nolint:gosec // ifindex fits
		if err := unix.SetsockoptPacketMreq(fd, unix.SOL_PACKET, unix.PACKET_ADD_MEMBERSHIP, &mreq); err != nil {
			return fail(err)
		}
	}
	a.fd = fd
	return a, nil
}

func (a *afPacket) Link() uint32    { return a.link }
func (a *afPacket) Backend() string { return "af_packet" }
func (a *afPacket) Close()          { a.stop.Store(true) }

func (a *afPacket) closeFD() { a.once.Do(func() { _ = unix.Close(a.fd) }) }

func (a *afPacket) Read() (Frame, error) {
	for {
		if a.stop.Load() {
			a.closeFD()
			return Frame{}, io.EOF
		}
		n, from, err := unix.Recvfrom(a.fd, a.buf, unix.MSG_TRUNC)
		if err != nil {
			if errors.Is(err, unix.EAGAIN) || errors.Is(err, unix.EINTR) {
				continue
			}
			a.closeFD()
			return Frame{}, err
		}
		ts := time.Now().UnixNano()
		ll, _ := from.(*unix.SockaddrLinklayer)
		// Loopback frames are seen twice (outgoing + incoming); keep one.
		if ll != nil && ll.Pkttype == unix.PACKET_OUTGOING && ll.Ifindex == a.loIdx {
			continue
		}
		capLen := min(n, len(a.buf))
		if !a.cooked {
			data := make([]byte, capLen)
			copy(data, a.buf[:capLen])
			return Frame{TS: ts, Data: data, OrigLen: n, Link: a.link}, nil
		}
		data := make([]byte, 16+capLen)
		if ll != nil {
			binary.BigEndian.PutUint16(data[0:], uint16(ll.Pkttype))
			binary.BigEndian.PutUint16(data[2:], ll.Hatype)
			halen := min(int(ll.Halen), 8)
			binary.BigEndian.PutUint16(data[4:], uint16(halen)) //nolint:gosec // ≤ 8
			copy(data[6:14], ll.Addr[:halen])
			binary.NativeEndian.PutUint16(data[14:], ll.Protocol) // already network order in memory
		}
		copy(data[16:], a.buf[:capLen])
		return Frame{TS: ts, Data: data, OrigLen: n + 16, Link: a.link}, nil
	}
}

func setDeathSig(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL}
}
