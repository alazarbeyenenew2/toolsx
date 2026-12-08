package apk

import (
	"encoding/binary"
	"errors"
	"sort"
	"strings"
)

// Minimal DEX reader. It extracts the class list (for the package map and the
// class browser) and the whole string pool (for the URL/secret scan). It does
// not disassemble bytecode: no instructions are decoded or executed.
//
// Layout reference: https://source.android.com/docs/core/runtime/dex-format

type dexInfo struct {
	// Classes are fully-qualified dotted names, e.g. "com.example.Main".
	Classes []string
	// Strings is the raw string-id pool, scanned for URLs and secrets.
	Strings []string
}

func parseDex(b []byte) (dexInfo, error) {
	var out dexInfo
	if len(b) < 112 || string(b[:4]) != "dex\n" {
		return out, errors.New("dex: bad magic")
	}
	le := binary.LittleEndian
	stringIDsSize := le.Uint32(b[56:])
	stringIDsOff := le.Uint32(b[60:])
	typeIDsSize := le.Uint32(b[64:])
	typeIDsOff := le.Uint32(b[68:])
	classDefsSize := le.Uint32(b[96:])
	classDefsOff := le.Uint32(b[100:])

	strs := make([]string, stringIDsSize)
	for i := uint32(0); i < stringIDsSize; i++ {
		p := int(stringIDsOff) + int(i)*4
		if p+4 > len(b) {
			break
		}
		dataOff := le.Uint32(b[p:])
		strs[i] = readDexString(b, int(dataOff))
	}
	out.Strings = strs

	// type_ids: each entry is a uint32 index into the string pool (a type
	// descriptor like "Lcom/example/Main;").
	typeDesc := make([]string, typeIDsSize)
	for i := uint32(0); i < typeIDsSize; i++ {
		p := int(typeIDsOff) + int(i)*4
		if p+4 > len(b) {
			break
		}
		idx := le.Uint32(b[p:])
		if int(idx) < len(strs) {
			typeDesc[i] = strs[idx]
		}
	}

	// class_def: the first uint32 is a type index for the class itself.
	for i := uint32(0); i < classDefsSize; i++ {
		p := int(classDefsOff) + int(i)*32
		if p+4 > len(b) {
			break
		}
		classIdx := le.Uint32(b[p:])
		if int(classIdx) < len(typeDesc) {
			if name := descriptorToClass(typeDesc[classIdx]); name != "" {
				out.Classes = append(out.Classes, name)
			}
		}
	}
	sort.Strings(out.Classes)
	return out, nil
}

// readDexString reads a ULEB128 length followed by MUTF-8 bytes. We treat the
// bytes as UTF-8, which is correct for the ASCII that URLs and keys use.
func readDexString(b []byte, off int) string {
	if off < 0 || off >= len(b) {
		return ""
	}
	n, used := uleb128(b[off:])
	if used < 0 {
		return ""
	}
	start := off + used
	if start > len(b) {
		return ""
	}
	end := start
	for end < len(b) && b[end] != 0 && end-start < int(n)*4+4 {
		end++
	}
	return string(b[start:end])
}

// uleb128 decodes an unsigned LEB128 value, returning it and the byte count.
func uleb128(b []byte) (uint32, int) {
	var result uint32
	var shift uint
	for i := 0; i < 5 && i < len(b); i++ {
		cur := b[i]
		result |= uint32(cur&0x7F) << shift
		if cur&0x80 == 0 {
			return result, i + 1
		}
		shift += 7
	}
	return 0, -1
}

// descriptorToClass turns "Lcom/example/Main;" into "com.example.Main".
// Arrays and primitives return "".
func descriptorToClass(d string) string {
	if len(d) < 3 || d[0] != 'L' || d[len(d)-1] != ';' {
		return ""
	}
	return strings.ReplaceAll(d[1:len(d)-1], "/", ".")
}
