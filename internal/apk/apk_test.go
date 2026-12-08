package apk

import (
	"archive/zip"
	"bytes"
	"encoding/binary"
	"strings"
	"testing"
	"unicode/utf16"
)

// --- low-level helpers ------------------------------------------------------

func TestULEB128(t *testing.T) {
	cases := []struct {
		in   []byte
		val  uint32
		used int
	}{
		{[]byte{0x00}, 0, 1},
		{[]byte{0x7f}, 127, 1},
		{[]byte{0x80, 0x01}, 128, 2},
		{[]byte{0xe5, 0x8e, 0x26}, 624485, 3},
	}
	for _, c := range cases {
		v, n := uleb128(c.in)
		if v != c.val || n != c.used {
			t.Errorf("uleb128(%x) = (%d,%d), want (%d,%d)", c.in, v, n, c.val, c.used)
		}
	}
}

func TestDescriptorToClass(t *testing.T) {
	if got := descriptorToClass("Lcom/example/Main;"); got != "com.example.Main" {
		t.Errorf("got %q", got)
	}
	if got := descriptorToClass("[I"); got != "" {
		t.Errorf("array should be empty, got %q", got)
	}
}

func TestBuildPackageTree(t *testing.T) {
	tree := buildPackageTree([]string{
		"com.example.Main", "com.example.util.A", "com.example.util.B", "androidx.core.X",
	})
	if tree.Total != 4 {
		t.Fatalf("root total = %d, want 4", tree.Total)
	}
	var com, androidx *PkgNode
	for _, c := range tree.Children {
		switch c.Full {
		case "com":
			com = c
		case "androidx":
			androidx = c
		}
	}
	if com == nil || com.Total != 3 {
		t.Fatalf("com subtree = %+v", com)
	}
	if androidx == nil || !androidx.Library {
		t.Fatalf("androidx should be flagged as a library package")
	}
}

func TestScanStrings(t *testing.T) {
	eps, secrets := scanStrings([]string{
		"base url is https://api.example.org/v1/users?x=1",
		"https://api.example.org/v1/users?x=1", // duplicate -> count 2
		"key=AIzaSyA1234567890abcdefghijklmnopqrstuv",
		"http://schemas.android.com/apk/res/android", // noise, dropped
	})
	if len(eps) != 1 {
		t.Fatalf("endpoints = %d, want 1 (%+v)", len(eps), eps)
	}
	if eps[0].Host != "api.example.org" || eps[0].Count != 2 {
		t.Errorf("endpoint = %+v", eps[0])
	}
	found := false
	for _, s := range secrets {
		if s.Kind == "Google API key" {
			found = true
			if strings.Contains(s.Preview, "mnopqrstuv") {
				t.Errorf("secret preview should be masked: %q", s.Preview)
			}
		}
	}
	if !found {
		t.Errorf("expected a Google API key secret, got %+v", secrets)
	}
}

func TestClassifyPermission(t *testing.T) {
	p := classifyPermission("android.permission.READ_SMS")
	if !p.Dangerous || p.Short != "SMS" {
		t.Errorf("READ_SMS = %+v", p)
	}
	if classifyPermission("android.permission.INTERNET").Dangerous {
		t.Errorf("INTERNET should not be dangerous")
	}
}

// --- end to end over a synthetic APK ---------------------------------------

func TestAnalyzeSyntheticAPK(t *testing.T) {
	manifest := axmlManifest()
	dex := buildDex([]string{
		"Lcom/example/Main;",
		"Lcom/example/net/Client;",
		"Landroidx/core/Widget;",
	}, []string{"contact us at https://api.realapp.io/v1/login"})

	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	write := func(name string, data []byte) {
		w, _ := zw.Create(name)
		w.Write(data)
	}
	write("AndroidManifest.xml", manifest)
	write("classes.dex", dex)
	zw.Close()

	res, sha, err := Analyze(buf.Bytes())
	if err != nil {
		t.Fatalf("Analyze: %v", err)
	}
	if len(sha) != 64 {
		t.Errorf("sha256 length = %d", len(sha))
	}
	if res.Package != "com.example.app" {
		t.Errorf("package = %q, want com.example.app", res.Package)
	}
	if res.MinSdk != 24 || res.TargetSdk != 33 {
		t.Errorf("sdk = min %d target %d", res.MinSdk, res.TargetSdk)
	}
	if !res.Debuggable {
		t.Errorf("debuggable flag not parsed")
	}
	// Permission.
	if len(res.Permissions) != 1 || res.Permissions[0].Name != "android.permission.CAMERA" {
		t.Errorf("permissions = %+v", res.Permissions)
	}
	// Exported activity with a deep link.
	var exported *Component
	for i := range res.Components {
		if res.Components[i].Name == "com.example.MainActivity" {
			exported = &res.Components[i]
		}
	}
	if exported == nil {
		t.Fatalf("MainActivity component not found: %+v", res.Components)
	}
	if !exported.Exported {
		t.Errorf("MainActivity should be exported (has intent-filter)")
	}
	if len(exported.DeepLinks) != 1 || exported.DeepLinks[0] != "https://app.example.com" {
		t.Errorf("deep links = %+v", exported.DeepLinks)
	}
	// Classes + package tree.
	if res.TotalClasses != 3 {
		t.Errorf("total classes = %d, want 3", res.TotalClasses)
	}
	if res.Packages.Total != 3 {
		t.Errorf("package tree total = %d", res.Packages.Total)
	}
	// Endpoint from the DEX string pool.
	if len(res.Endpoints) != 1 || res.Endpoints[0].Host != "api.realapp.io" {
		t.Errorf("endpoints = %+v", res.Endpoints)
	}
	// The readable DEX string is searchable; the type descriptors are not.
	if res.StringCount < 1 {
		t.Errorf("expected notable strings, got %d", res.StringCount)
	}
	hasURL, hasDesc := false, false
	for _, s := range res.Strings {
		if strings.Contains(s, "realapp.io") {
			hasURL = true
		}
		if strings.HasPrefix(s, "Lcom/example") {
			hasDesc = true
		}
	}
	if !hasURL {
		t.Errorf("expected the URL string to be explorable, got %+v", res.Strings)
	}
	if hasDesc {
		t.Errorf("type descriptors should be filtered out of explorable strings")
	}
}

func TestInterestingString(t *testing.T) {
	keep := []string{"https://api.example.com/v1", "Hello, world!", "SELECT * FROM users", "config/app.json"}
	drop := []string{"Lcom/example/Main;", "[I", "(Ljava/lang/String;)V", "ab", "\x01\x02\x03binary"}
	for _, s := range keep {
		if !interestingString(s) {
			t.Errorf("should keep %q", s)
		}
	}
	for _, s := range drop {
		if interestingString(s) {
			t.Errorf("should drop %q", s)
		}
	}
}

// --- synthetic-format builders ---------------------------------------------

// axmlManifest hand-builds a compiled binary XML manifest equivalent to:
//
//	<manifest package="com.example.app" versionName="1.0">
//	  <uses-sdk minSdkVersion="24" targetSdkVersion="33"/>
//	  <uses-permission name="android.permission.CAMERA"/>
//	  <application debuggable="true">
//	    <activity name="com.example.MainActivity" exported="true">
//	      <intent-filter>
//	        <data scheme="https" host="app.example.com"/>
//	      </intent-filter>
//	    </activity>
//	  </application>
//	</manifest>
func axmlManifest() []byte {
	b := newAXMLBuilder()
	b.start("manifest", kv{"package", "com.example.app"}, kv{"versionName", "1.0"})
	b.start("uses-sdk", kv{"minSdkVersion", "24"}, kv{"targetSdkVersion", "33"})
	b.end("uses-sdk")
	b.start("uses-permission", kv{"name", "android.permission.CAMERA"})
	b.end("uses-permission")
	b.start("application", kv{"debuggable", "true"})
	b.start("activity", kv{"name", "com.example.MainActivity"}, kv{"exported", "true"})
	b.start("intent-filter")
	b.start("data", kv{"scheme", "https"}, kv{"host", "app.example.com"})
	b.end("data")
	b.end("intent-filter")
	b.end("activity")
	b.end("application")
	b.end("manifest")
	return b.bytes()
}

type kv struct{ k, v string }

type axmlBuilder struct {
	strs   []string
	strIdx map[string]uint32
	chunks []byte
}

func newAXMLBuilder() *axmlBuilder {
	return &axmlBuilder{strIdx: map[string]uint32{}}
}

func (b *axmlBuilder) intern(s string) uint32 {
	if i, ok := b.strIdx[s]; ok {
		return i
	}
	i := uint32(len(b.strs))
	b.strs = append(b.strs, s)
	b.strIdx[s] = i
	return i
}

func (b *axmlBuilder) start(name string, attrs ...kv) {
	nameIdx := b.intern(name)
	for _, a := range attrs {
		b.intern(a.k)
		b.intern(a.v)
	}
	body := make([]byte, 0, 28+len(attrs)*20)
	body = append(body, le32(1)...)          // lineNumber
	body = append(body, le32(0xFFFFFFFF)...) // comment
	body = append(body, le32(0xFFFFFFFF)...) // ns
	body = append(body, le32(nameIdx)...)    // name
	body = append(body, le16(20)...)         // attributeStart
	body = append(body, le16(20)...)         // attributeSize
	body = append(body, le16(uint16(len(attrs)))...)
	body = append(body, le16(0)...) // idIndex
	body = append(body, le16(0)...) // classIndex
	body = append(body, le16(0)...) // styleIndex
	for _, a := range attrs {
		vi := b.strIdx[a.v]
		body = append(body, le32(0xFFFFFFFF)...) // ns
		body = append(body, le32(b.strIdx[a.k])...)
		body = append(body, le32(vi)...) // rawValue
		body = append(body, le16(8)...)  // size
		body = append(body, 0)           // res0
		body = append(body, typeString)  // dataType
		body = append(body, le32(vi)...) // data
	}
	b.chunks = append(b.chunks, chunk(chunkXMLStartTag, 16, body)...)
}

func (b *axmlBuilder) end(name string) {
	nameIdx := b.intern(name)
	body := make([]byte, 0, 16)
	body = append(body, le32(1)...)          // lineNumber
	body = append(body, le32(0xFFFFFFFF)...) // comment
	body = append(body, le32(0xFFFFFFFF)...) // ns
	body = append(body, le32(nameIdx)...)    // name
	b.chunks = append(b.chunks, chunk(chunkXMLEndTag, 16, body)...)
}

func (b *axmlBuilder) bytes() []byte {
	pool := buildStringPool(b.strs)
	inner := append(pool, b.chunks...)
	out := chunk(0x0003, 8, inner)
	return out
}

func buildStringPool(strs []string) []byte {
	var data []byte
	offsets := make([]uint32, len(strs))
	for i, s := range strs {
		offsets[i] = uint32(len(data))
		u := utf16.Encode([]rune(s))
		data = append(data, le16(uint16(len(u)))...)
		for _, c := range u {
			data = append(data, le16(c)...)
		}
		data = append(data, 0, 0) // null terminator
	}
	for len(data)%4 != 0 {
		data = append(data, 0)
	}
	// body (after the 8-byte chunk header): header fields + offsets + data.
	stringsStart := 28 + 4*len(strs)
	body := make([]byte, 0, stringsStart-8+len(data))
	body = append(body, le32(uint32(len(strs)))...) // stringCount
	body = append(body, le32(0)...)                 // styleCount
	body = append(body, le32(0)...)                 // flags (UTF-16)
	body = append(body, le32(uint32(stringsStart))...)
	body = append(body, le32(0)...) // stylesStart
	for _, o := range offsets {
		body = append(body, le32(o)...)
	}
	body = append(body, data...)
	return chunk(chunkStringPool, 28, body)
}

// chunk wraps body with an 8-byte ResChunk_header (type, headerSize, size).
func chunk(ctype uint16, headerSize uint16, body []byte) []byte {
	size := uint32(8 + len(body))
	out := make([]byte, 0, size)
	out = append(out, le16(ctype)...)
	out = append(out, le16(headerSize)...)
	out = append(out, le32(size)...)
	out = append(out, body...)
	return out
}

// buildDex writes a minimal DEX that exposes only the fields parseDex reads:
// the string, type and class_def tables.
func buildDex(typeDescs []string, extraStrings []string) []byte {
	strs := append([]string{}, typeDescs...)
	strs = append(strs, extraStrings...)

	// Layout: header(112) | string_ids | type_ids | class_defs | string data.
	const headerSize = 112
	stringIDsOff := headerSize
	typeIDsOff := stringIDsOff + 4*len(strs)
	classDefsOff := typeIDsOff + 4*len(typeDescs)
	stringDataOff := classDefsOff + 32*len(typeDescs)

	// Encode string data and record each absolute offset.
	var sdata []byte
	strOffsets := make([]int, len(strs))
	for i, s := range strs {
		strOffsets[i] = stringDataOff + len(sdata)
		sdata = append(sdata, byte(len(s))) // uleb128 len (short strings only)
		sdata = append(sdata, []byte(s)...)
		sdata = append(sdata, 0)
	}

	total := stringDataOff + len(sdata)
	b := make([]byte, total)
	copy(b, "dex\n035\x00")
	put32 := func(off int, v uint32) { binary.LittleEndian.PutUint32(b[off:], v) }

	put32(56, uint32(len(strs)))      // string_ids_size
	put32(60, uint32(stringIDsOff))   // string_ids_off
	put32(64, uint32(len(typeDescs))) // type_ids_size
	put32(68, uint32(typeIDsOff))     // type_ids_off
	put32(96, uint32(len(typeDescs))) // class_defs_size
	put32(100, uint32(classDefsOff))  // class_defs_off

	for i := range strs {
		put32(stringIDsOff+4*i, uint32(strOffsets[i]))
	}
	for i := range typeDescs {
		put32(typeIDsOff+4*i, uint32(i)) // type i -> string i
	}
	for i := range typeDescs {
		put32(classDefsOff+32*i, uint32(i)) // class i -> type i
	}
	copy(b[stringDataOff:], sdata)
	return b
}

func le16(v uint16) []byte {
	b := make([]byte, 2)
	binary.LittleEndian.PutUint16(b, v)
	return b
}
func le32(v uint32) []byte {
	b := make([]byte, 4)
	binary.LittleEndian.PutUint32(b, v)
	return b
}
