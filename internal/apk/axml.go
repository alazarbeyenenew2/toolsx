package apk

import (
	"encoding/binary"
	"errors"
	"fmt"
	"unicode/utf16"
)

// Android binary-XML (AXML) decoder. It turns a compiled AndroidManifest.xml
// into a small element tree. Only the pieces a manifest needs are decoded:
// elements, their string/int attributes and nesting. Styles and namespaces are
// ignored. The format is documented in AOSP ResourceTypes.h.
//
// This parser never executes anything; it only reads bytes from the archive.

const (
	chunkStringPool  = 0x0001
	chunkXMLStartTag = 0x0102
	chunkXMLEndTag   = 0x0103

	utf8Flag = 1 << 8

	typeReference = 0x01
	typeString    = 0x03
	typeIntDec    = 0x10
	typeIntHex    = 0x11
	typeIntBool   = 0x12
)

// xmlNode is one element of the decoded manifest tree.
type xmlNode struct {
	Name     string
	Attrs    map[string]string
	Children []*xmlNode
}

func (n *xmlNode) attr(k string) string { return n.Attrs[k] }

// find returns all descendant elements (any depth) with the given tag name.
func (n *xmlNode) find(name string) []*xmlNode {
	var out []*xmlNode
	var walk func(*xmlNode)
	walk = func(c *xmlNode) {
		for _, ch := range c.Children {
			if ch.Name == name {
				out = append(out, ch)
			}
			walk(ch)
		}
	}
	walk(n)
	return out
}

// decodeAXML parses a compiled binary XML document into a node tree.
func decodeAXML(b []byte) (*xmlNode, error) {
	if len(b) < 8 {
		return nil, errors.New("axml: too short")
	}
	// Outer chunk header: type(2) headerSize(2) size(4). Some tools emit
	// type 0x0003 (XML); be lenient and just scan chunks after the header.
	off := 8
	var pool *stringPool
	root := &xmlNode{Name: "", Attrs: map[string]string{}}
	stack := []*xmlNode{root}

	for off+8 <= len(b) {
		ctype := binary.LittleEndian.Uint16(b[off:])
		csize := binary.LittleEndian.Uint32(b[off+4:])
		if csize < 8 || off+int(csize) > len(b) {
			break
		}
		chunk := b[off : off+int(csize)]
		switch ctype {
		case chunkStringPool:
			p, err := parseStringPool(chunk)
			if err != nil {
				return nil, err
			}
			pool = p
		case chunkXMLStartTag:
			if pool == nil {
				return nil, errors.New("axml: element before string pool")
			}
			node, err := parseStartTag(chunk, pool)
			if err != nil {
				return nil, err
			}
			parent := stack[len(stack)-1]
			parent.Children = append(parent.Children, node)
			stack = append(stack, node)
		case chunkXMLEndTag:
			if len(stack) > 1 {
				stack = stack[:len(stack)-1]
			}
		}
		off += int(csize)
	}
	if len(root.Children) == 0 {
		return nil, errors.New("axml: no elements decoded")
	}
	return root.Children[0], nil
}

type stringPool struct {
	strings []string
}

func (p *stringPool) at(i uint32) string {
	if i == 0xFFFFFFFF || int(i) >= len(p.strings) {
		return ""
	}
	return p.strings[i]
}

func parseStringPool(b []byte) (*stringPool, error) {
	if len(b) < 28 {
		return nil, errors.New("axml: string pool too short")
	}
	count := binary.LittleEndian.Uint32(b[8:])
	flags := binary.LittleEndian.Uint32(b[16:])
	stringsStart := binary.LittleEndian.Uint32(b[20:])
	utf8 := flags&utf8Flag != 0

	if int(count) > len(b) { // sanity bound against corrupt headers
		return nil, errors.New("axml: implausible string count")
	}
	offsets := make([]uint32, 0, count)
	p := 28
	for i := uint32(0); i < count; i++ {
		if p+4 > len(b) {
			return nil, errors.New("axml: truncated string offsets")
		}
		offsets = append(offsets, binary.LittleEndian.Uint32(b[p:]))
		p += 4
	}
	pool := &stringPool{strings: make([]string, 0, count)}
	for _, o := range offsets {
		base := int(stringsStart) + int(o)
		if base < 0 || base >= len(b) {
			pool.strings = append(pool.strings, "")
			continue
		}
		pool.strings = append(pool.strings, readPoolString(b[base:], utf8))
	}
	return pool, nil
}

// readPoolString decodes one length-prefixed string. UTF-8 strings use two
// length fields (char count, byte count); UTF-16 uses a single uint16 length.
func readPoolString(b []byte, utf8 bool) string {
	if utf8 {
		_, n := decodeLen8(b)
		if n < 0 {
			return ""
		}
		b = b[n:]
		blen, n2 := decodeLen8(b)
		if n2 < 0 || blen < 0 || blen > len(b)-n2 {
			return ""
		}
		return string(b[n2 : n2+blen])
	}
	if len(b) < 2 {
		return ""
	}
	l := int(binary.LittleEndian.Uint16(b))
	b = b[2:]
	if l&0x8000 != 0 { // long form
		if len(b) < 2 {
			return ""
		}
		l = ((l & 0x7FFF) << 16) | int(binary.LittleEndian.Uint16(b))
		b = b[2:]
	}
	if l*2 > len(b) {
		l = len(b) / 2
	}
	u := make([]uint16, l)
	for i := 0; i < l; i++ {
		u[i] = binary.LittleEndian.Uint16(b[i*2:])
	}
	return string(utf16.Decode(u))
}

// decodeLen8 reads a UTF-8 pool length field (1 or 2 bytes). Returns the value
// and the number of bytes consumed, or -1 on overrun.
func decodeLen8(b []byte) (int, int) {
	if len(b) < 1 {
		return 0, -1
	}
	if b[0]&0x80 == 0 {
		return int(b[0]), 1
	}
	if len(b) < 2 {
		return 0, -1
	}
	return (int(b[0]&0x7F) << 8) | int(b[1]), 2
}

func parseStartTag(b []byte, pool *stringPool) (*xmlNode, error) {
	// header(8) lineNumber(4) comment(4) ns(4) name(4) attrStart(2) attrSize(2)
	// attrCount(2) idIndex(2) classIndex(2) styleIndex(2) then attributes.
	if len(b) < 36 {
		return nil, errors.New("axml: short start tag")
	}
	nameRef := binary.LittleEndian.Uint32(b[20:])
	attrStart := binary.LittleEndian.Uint16(b[24:])
	attrSize := binary.LittleEndian.Uint16(b[26:])
	attrCount := binary.LittleEndian.Uint16(b[28:])
	if attrSize == 0 {
		attrSize = 20
	}
	node := &xmlNode{Name: pool.at(nameRef), Attrs: make(map[string]string, attrCount)}

	// attributeStart is measured from the start of the attrExt struct, which
	// begins 16 bytes into the chunk (after the 8-byte chunk header and the
	// 8-byte ResXMLTree_node). The usual value is 20, putting attributes at 36.
	p := 16 + int(attrStart)
	for i := 0; i < int(attrCount); i++ {
		if p+20 > len(b) {
			break
		}
		nameIdx := binary.LittleEndian.Uint32(b[p+4:])
		rawValue := binary.LittleEndian.Uint32(b[p+8:])
		dataType := b[p+15]
		data := binary.LittleEndian.Uint32(b[p+16:])
		key := pool.at(nameIdx)
		if key != "" {
			node.Attrs[key] = attrValue(pool, rawValue, dataType, data)
		}
		p += int(attrSize)
	}
	return node, nil
}

func attrValue(pool *stringPool, rawValue uint32, dataType byte, data uint32) string {
	if rawValue != 0xFFFFFFFF {
		if s := pool.at(rawValue); s != "" {
			return s
		}
	}
	switch dataType {
	case typeString:
		return pool.at(data)
	case typeReference:
		return fmt.Sprintf("@0x%08x", data)
	case typeIntBool:
		if data != 0 {
			return "true"
		}
		return "false"
	case typeIntHex:
		return fmt.Sprintf("0x%x", data)
	case typeIntDec:
		return fmt.Sprintf("%d", int32(data))
	default:
		return fmt.Sprintf("%d", int32(data))
	}
}
