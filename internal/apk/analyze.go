// Package apk statically analyses Android application packages: it reads the
// manifest, signing certificate, DEX class list and embedded strings to build
// an attack-surface overview, a package map, a class browser and lists of
// endpoints and likely secrets. Nothing in the APK is executed; the archive is
// only read as data.
package apk

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"sort"
	"strconv"
	"strings"
)

// MaxUploadBytes bounds an uploaded APK. 300 MB covers almost all real apps.
const MaxUploadBytes = 300 << 20

// maxClasses caps the stored class list so one huge app cannot bloat the row.
const maxClasses = 40000

// Permission is one requested permission with a risk hint.
type Permission struct {
	Name      string `json:"name"`
	Short     string `json:"short"`
	Dangerous bool   `json:"dangerous"`
}

// Component is an app component (activity/service/receiver/provider).
type Component struct {
	Type        string   `json:"type"`
	Name        string   `json:"name"`
	Exported    bool     `json:"exported"`
	ExportedSet bool     `json:"exported_set"`
	Permission  string   `json:"permission"`
	Actions     []string `json:"actions"`
	Categories  []string `json:"categories"`
	DeepLinks   []string `json:"deep_links"`
}

// PkgNode is a node in the package tree, sized by the number of classes in its
// subtree. The UI renders the top level as a treemap and drills in from there.
type PkgNode struct {
	Name     string     `json:"name"`
	Full     string     `json:"full"`
	Classes  int        `json:"classes"` // classes directly in this package
	Total    int        `json:"total"`   // classes in the whole subtree
	Library  bool       `json:"library"` // a known framework/library package
	Children []*PkgNode `json:"children,omitempty"`
}

// Result is the full analysis stored per uploaded APK.
type Result struct {
	Package      string       `json:"package"`
	VersionName  string       `json:"version_name"`
	VersionCode  string       `json:"version_code"`
	MinSdk       int          `json:"min_sdk"`
	TargetSdk    int          `json:"target_sdk"`
	Debuggable   bool         `json:"debuggable"`
	AllowBackup  bool         `json:"allow_backup"`
	Cleartext    *bool        `json:"cleartext"` // nil = default (depends on target SDK)
	Permissions  []Permission `json:"permissions"`
	Components   []Component  `json:"components"`
	Certs        []CertInfo   `json:"certs"`
	Endpoints    []Endpoint   `json:"endpoints"`
	Secrets      []Secret     `json:"secrets"`
	Packages     *PkgNode     `json:"packages"`
	Classes      []string     `json:"classes"`
	TotalClasses int          `json:"total_classes"`
	DexFiles     int          `json:"dex_files"`
	Strings      []string     `json:"strings"`
	StringCount  int          `json:"string_count"` // distinct notable strings seen
	Warnings     []string     `json:"warnings"`
}

// Analyze parses an APK from raw bytes. It never fails for a readable zip: it
// collects what it can and records anything missing under Warnings.
func Analyze(raw []byte) (Result, string, error) {
	sum := sha256.Sum256(raw)
	sha := hex.EncodeToString(sum[:])

	zr, err := zip.NewReader(bytes.NewReader(raw), int64(len(raw)))
	if err != nil {
		return Result{}, sha, fmt.Errorf("not a valid APK/zip: %w", err)
	}

	var res Result
	var strPool []string
	var sigDER [][]byte

	for _, f := range zr.File {
		name := f.Name
		switch {
		case name == "AndroidManifest.xml":
			if b, err := readZip(f); err == nil {
				if node, err := decodeAXML(b); err == nil {
					parseManifest(node, &res)
				} else {
					res.Warnings = append(res.Warnings, "could not decode AndroidManifest.xml: "+err.Error())
				}
			}
		case strings.HasPrefix(name, "classes") && strings.HasSuffix(name, ".dex"):
			res.DexFiles++
			if b, err := readZip(f); err == nil {
				if di, err := parseDex(b); err == nil {
					res.Classes = append(res.Classes, di.Classes...)
					strPool = append(strPool, di.Strings...)
				} else {
					res.Warnings = append(res.Warnings, name+": "+err.Error())
				}
			}
		case strings.HasPrefix(name, "META-INF/") &&
			(strings.HasSuffix(name, ".RSA") || strings.HasSuffix(name, ".DSA") || strings.HasSuffix(name, ".EC")):
			if b, err := readZip(f); err == nil {
				sigDER = append(sigDER, b)
			}
		case name == "res/values/strings.xml" || strings.HasPrefix(name, "assets/"):
			// Plain-text assets and string resources often hold URLs/keys.
			if f.UncompressedSize64 < 4<<20 {
				if b, err := readZip(f); err == nil && isMostlyText(b) {
					strPool = append(strPool, string(b))
				}
			}
		}
	}

	if res.Package == "" {
		res.Warnings = append(res.Warnings, "no package name found in manifest")
	}
	for _, der := range sigDER {
		res.Certs = append(res.Certs, extractCerts(der)...)
	}
	if len(res.Certs) == 0 {
		res.Warnings = append(res.Warnings, "no v1 (JAR) signature found; v2/v3-only signing blocks are not parsed")
	}

	res.TotalClasses = len(res.Classes)
	res.Packages = buildPackageTree(res.Classes)
	if len(res.Classes) > maxClasses {
		res.Classes = res.Classes[:maxClasses]
		res.Warnings = append(res.Warnings, fmt.Sprintf("class list truncated to %d entries", maxClasses))
	}
	res.Endpoints, res.Secrets = scanStrings(strPool)
	res.Strings, res.StringCount = collectStrings(strPool)

	// Stable component ordering: exported first, then by type and name.
	sort.SliceStable(res.Components, func(i, j int) bool {
		a, b := res.Components[i], res.Components[j]
		if a.Exported != b.Exported {
			return a.Exported
		}
		if a.Type != b.Type {
			return a.Type < b.Type
		}
		return a.Name < b.Name
	})
	return res, sha, nil
}

func readZip(f *zip.File) ([]byte, error) {
	rc, err := f.Open()
	if err != nil {
		return nil, err
	}
	defer rc.Close()
	// Guard against zip bombs: cap any single entry we read into memory.
	return io.ReadAll(io.LimitReader(rc, 64<<20))
}

func parseManifest(m *xmlNode, res *Result) {
	res.Package = m.attr("package")
	res.VersionName = m.attr("versionName")
	res.VersionCode = m.attr("versionCode")
	if res.VersionName == "" {
		res.Warnings = append(res.Warnings, "versionName not set")
	}

	for _, u := range m.find("uses-sdk") {
		res.MinSdk = atoi(u.attr("minSdkVersion"))
		res.TargetSdk = atoi(u.attr("targetSdkVersion"))
	}
	for _, p := range m.find("uses-permission") {
		if n := p.attr("name"); n != "" {
			res.Permissions = append(res.Permissions, classifyPermission(n))
		}
	}
	sort.Slice(res.Permissions, func(i, j int) bool {
		if res.Permissions[i].Dangerous != res.Permissions[j].Dangerous {
			return res.Permissions[i].Dangerous
		}
		return res.Permissions[i].Name < res.Permissions[j].Name
	})

	app := firstChild(m, "application")
	if app != nil {
		res.Debuggable = app.attr("debuggable") == "true"
		res.AllowBackup = app.attr("allowBackup") != "false" // default true
		if v := app.attr("usesCleartextTraffic"); v != "" {
			b := v == "true"
			res.Cleartext = &b
		}
		for _, tag := range []string{"activity", "activity-alias", "service", "receiver", "provider"} {
			for _, c := range app.find(tag) {
				res.Components = append(res.Components, parseComponent(tag, c))
			}
		}
	}
}

func parseComponent(tag string, c *xmlNode) Component {
	comp := Component{Type: normalizeType(tag), Name: c.attr("name"), Permission: c.attr("permission")}
	filters := c.find("intent-filter")
	if v := c.attr("exported"); v != "" {
		comp.Exported = v == "true"
		comp.ExportedSet = true
	} else {
		// Android's default: exported when an intent-filter is present, except
		// providers (which default to the opposite and need explicit export).
		comp.Exported = len(filters) > 0 && comp.Type != "provider"
	}
	seenAct, seenCat, seenLink := map[string]bool{}, map[string]bool{}, map[string]bool{}
	for _, flt := range filters {
		for _, a := range flt.find("action") {
			if n := a.attr("name"); n != "" && !seenAct[n] {
				seenAct[n] = true
				comp.Actions = append(comp.Actions, n)
			}
		}
		for _, cat := range flt.find("category") {
			if n := cat.attr("name"); n != "" && !seenCat[n] {
				seenCat[n] = true
				comp.Categories = append(comp.Categories, n)
			}
		}
		for _, d := range flt.find("data") {
			scheme, host := d.attr("scheme"), d.attr("host")
			if scheme == "" {
				continue
			}
			link := scheme + "://"
			if host != "" {
				link += host
			}
			if !seenLink[link] {
				seenLink[link] = true
				comp.DeepLinks = append(comp.DeepLinks, link)
			}
		}
	}
	return comp
}

func normalizeType(tag string) string {
	if tag == "activity-alias" {
		return "activity"
	}
	return tag
}

func firstChild(n *xmlNode, name string) *xmlNode {
	for _, c := range n.Children {
		if c.Name == name {
			return c
		}
	}
	return nil
}

func atoi(s string) int {
	s = strings.TrimSpace(s)
	if strings.HasPrefix(s, "0x") {
		if v, err := strconv.ParseInt(s[2:], 16, 64); err == nil {
			return int(v)
		}
	}
	v, _ := strconv.Atoi(s)
	return v
}

// buildPackageTree groups classes into a package hierarchy sized by class count.
func buildPackageTree(classes []string) *PkgNode {
	root := &PkgNode{Name: "", Full: ""}
	index := map[string]*PkgNode{"": root}
	for _, cls := range classes {
		pkg := cls
		if i := strings.LastIndex(cls, "."); i >= 0 {
			pkg = cls[:i]
		} else {
			pkg = ""
		}
		node := ensurePkg(index, pkg)
		node.Classes++
	}
	// Roll up subtree totals and sort children by size.
	var roll func(*PkgNode) int
	roll = func(n *PkgNode) int {
		total := n.Classes
		for _, ch := range n.Children {
			total += roll(ch)
		}
		n.Total = total
		sort.Slice(n.Children, func(i, j int) bool { return n.Children[i].Total > n.Children[j].Total })
		return total
	}
	roll(root)
	return root
}

func ensurePkg(index map[string]*PkgNode, full string) *PkgNode {
	if n, ok := index[full]; ok {
		return n
	}
	parent := ""
	name := full
	if i := strings.LastIndex(full, "."); i >= 0 {
		parent = full[:i]
		name = full[i+1:]
	}
	p := ensurePkg(index, parent)
	n := &PkgNode{Name: name, Full: full, Library: isLibraryPackage(full)}
	p.Children = append(p.Children, n)
	index[full] = n
	return n
}

var libPrefixes = []string{
	"android.", "androidx.", "android.support.", "com.android.", "kotlin.", "kotlinx.",
	"java.", "javax.", "dalvik.", "org.jetbrains.", "com.google.android.gms.",
	"com.google.android.material.", "com.google.firebase.", "com.google.common.",
	"com.squareup.", "okhttp3.", "okio.", "retrofit2.", "io.reactivex.", "rx.",
	"dagger.", "javax.inject.", "org.apache.", "org.json.", "com.bumptech.glide.",
	"com.facebook.", "io.flutter.", "com.unity3d.",
}

func isLibraryPackage(pkg string) bool {
	for _, p := range libPrefixes {
		if pkg == strings.TrimSuffix(p, ".") || strings.HasPrefix(pkg, p) {
			return true
		}
	}
	return false
}

func isMostlyText(b []byte) bool {
	if len(b) == 0 {
		return false
	}
	n := len(b)
	if n > 4096 {
		n = 4096
	}
	nontext := 0
	for _, c := range b[:n] {
		if c == 0 || (c < 0x09) {
			nontext++
		}
	}
	return nontext*20 < n
}

// ErrEmpty is returned when an upload is empty.
var ErrEmpty = errors.New("empty upload")
