// Package ipclass classifies an IP as datacenter, residential_proxy, or unknown
// from two embedded positive sets. It does no I/O and has no global mutation
// after the range tables are parsed.
//
// A datacenter/hosting hit wins. A residential-proxy hit is a separate positive
// match. Anything else — including a public address that is simply not in the
// datacenter table — is unknown. Missing a datacenter match is not evidence of
// a residential proxy.
package ipclass

import (
	_ "embed"
	"net"
	"strings"
	"sync"
	"sync/atomic"
)

//go:embed data/datacenter_ranges.csv
var datacenterCSV []byte

//go:embed data/residential_proxy_ranges.csv
var residentialProxyCSV []byte

var (
	rangesOnce sync.Once
	dcRanges   []net.IPNet
	rpRanges   []net.IPNet
)

// Runtime overrides. The host installs the values produced by its data-source
// providers (embedded defaults are just the lowest-priority provider), so the
// range tables can come from a local directory or a remote cloud library
// without touching this package.
var (
	dcOverride  atomic.Pointer[[]net.IPNet]
	rpOverride  atomic.Pointer[[]net.IPNet]
	orgOverride atomic.Pointer[[]string]
)

// SetDatacenterRanges installs the runtime datacenter prefix set. Passing nil
// restores the embedded table.
func SetDatacenterRanges(nets []net.IPNet) {
	if nets == nil {
		dcOverride.Store(nil)
		dcIndex.Store(newRangeIndex(DefaultDatacenterRanges()))
		return
	}
	cp := append([]net.IPNet(nil), nets...)
	dcOverride.Store(&cp)
	// Rebuild the index from the new table: the hot path reads only it, so a
	// stale index would make an installed override do nothing.
	dcIndex.Store(newRangeIndex(cp))
}

// SetResidentialRanges installs the runtime residential-proxy prefix set.
// Passing nil restores the embedded table.
func SetResidentialRanges(nets []net.IPNet) {
	if nets == nil {
		rpOverride.Store(nil)
		rpIndex.Store(newRangeIndex(DefaultResidentialRanges()))
		return
	}
	cp := append([]net.IPNet(nil), nets...)
	rpOverride.Store(&cp)
	rpIndex.Store(newRangeIndex(cp))
}

// SetDatacenterOrgKeywords installs the runtime hosting-brand keyword list.
// Passing nil restores the embedded list.
func SetDatacenterOrgKeywords(kw []string) {
	if kw == nil {
		orgOverride.Store(nil)
		return
	}
	cp := append([]string(nil), kw...)
	orgOverride.Store(&cp)
}

// DefaultDatacenterRanges returns the compiled-in datacenter table (ignoring
// runtime overrides). Used to seed the builtin provider at start-up.
func DefaultDatacenterRanges() []net.IPNet {
	initRanges()
	return dcRanges
}

// DefaultResidentialRanges returns the compiled-in residential-proxy table.
func DefaultResidentialRanges() []net.IPNet {
	initRanges()
	return rpRanges
}

// DatacenterRanges returns the effective datacenter set (runtime override or
// the embedded table).
func DatacenterRanges() []net.IPNet {
	if p := dcOverride.Load(); p != nil {
		return *p
	}
	initRanges()
	return dcRanges
}

// ResidentialRanges returns the effective residential-proxy set.
func ResidentialRanges() []net.IPNet {
	if p := rpOverride.Load(); p != nil {
		return *p
	}
	initRanges()
	return rpRanges
}

// DatacenterOrgKeywords returns the effective hosting-brand keyword list.
func DatacenterOrgKeywords() []string {
	if p := orgOverride.Load(); p != nil {
		return *p
	}
	return dcOrgKeywords
}

func initRanges() {
	rangesOnce.Do(func() {
		dcRanges = parseCIDRs(datacenterCSV)
		rpRanges = parseCIDRs(residentialProxyCSV)
		dcIndex.Store(newRangeIndex(dcRanges))
		rpIndex.Store(newRangeIndex(rpRanges))
	})
}

// parseCIDRs reads one CIDR per line. Blank lines and lines starting with '#'
// are comments. A comma, if present, starts a trailing note and is not part of
// the prefix. This is line-oriented on purpose: encoding/csv treats quotes in
// a comment as syntax and would drop the rest of the file.
func parseCIDRs(raw []byte) []net.IPNet {
	var out []net.IPNet
	for _, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		field := line
		if i := strings.IndexByte(field, ','); i >= 0 {
			field = strings.TrimSpace(field[:i])
		}
		field = strings.Trim(field, `"`)
		if _, n, err := net.ParseCIDR(field); err == nil {
			out = append(out, *n)
		}
	}
	return out
}

func inRanges(ip net.IP, ranges []net.IPNet) bool {
	for _, n := range ranges {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

// rangeIndex is a lookup accelerator for one range table. The datacenter table
// holds ~15k prefixes and Classify runs on every echoed request; a linear scan
// measured ~42µs per call on a fast CPU, which a caller can turn into seconds
// of CPU per second of traffic. Prefixes are bucketed by their first address
// byte (IPv4) or first two bytes (IPv6), so the scan only touches candidates
// that can possibly match. An entry whose bucket is unknown (a non-standard
// mask) falls back into every bucket, keeping the result identical to a full
// scan.
type rangeIndex struct {
	// IPv4 prefixes of /16 or longer are keyed by their first two octets;
	// shorter ones go to v4Rest, which every IPv4 lookup also scans.
	v4     map[uint16][]net.IPNet
	v6     map[uint16][]net.IPNet // keyed by the first two bytes
	v4Rest []net.IPNet
	v6Rest []net.IPNet
}

func newRangeIndex(ranges []net.IPNet) *rangeIndex {
	idx := &rangeIndex{
		v4: make(map[uint16][]net.IPNet, 1024),
		v6: make(map[uint16][]net.IPNet, 64),
	}
	for _, n := range ranges {
		ip4 := n.IP.To4()
		ones, bits := n.Mask.Size()
		switch {
		case ip4 != nil && bits == 32:
			if ones < 16 {
				// A prefix shorter than /16 straddles keys: keep it in the
				// fallback list so correctness never depends on the bucket.
				idx.v4Rest = append(idx.v4Rest, n)
				continue
			}
			key := uint16(ip4[0])<<8 | uint16(ip4[1])
			idx.v4[key] = append(idx.v4[key], n)
		case ip4 == nil && bits == 128:
			if ones < 16 {
				idx.v6Rest = append(idx.v6Rest, n)
				continue
			}
			key := uint16(n.IP[0])<<8 | uint16(n.IP[1])
			idx.v6[key] = append(idx.v6[key], n)
		default:
			// A mask that is not an IPv4 or IPv6 width (crafted table): check
			// it for both families rather than dropping it.
			idx.v4Rest = append(idx.v4Rest, n)
			idx.v6Rest = append(idx.v6Rest, n)
		}
	}
	return idx
}

func (idx *rangeIndex) contains(ip net.IP) bool {
	if idx == nil {
		return false
	}
	if v4 := ip.To4(); v4 != nil {
		key := uint16(v4[0])<<8 | uint16(v4[1])
		for _, n := range idx.v4[key] {
			if n.Contains(v4) {
				return true
			}
		}
		return inRanges(v4, idx.v4Rest)
	}
	if len(ip) == net.IPv6len {
		key := uint16(ip[0])<<8 | uint16(ip[1])
		for _, n := range idx.v6[key] {
			if n.Contains(ip) {
				return true
			}
		}
	}
	return inRanges(ip, idx.v6Rest)
}

// The indexes are rebuilt whenever the effective table changes. The embedded
// tables never change; overrides are installed a handful of times at startup
// and on a provider edit, so rebuilding eagerly keeps the hot path allocation
// free.
var (
	dcIndex atomic.Pointer[rangeIndex]
	rpIndex atomic.Pointer[rangeIndex]
)

// Classify returns "datacenter", "residential_proxy", or "unknown".
func Classify(ipStr string) string {
	initRanges()
	ip := net.ParseIP(ipStr)
	if ip == nil {
		return "unknown"
	}
	// Hosting wins when a prefix is in both sets: a 机房 address stays 机房.
	if dcIndex.Load().contains(ip) {
		return "datacenter"
	}
	if ip.IsLoopback() || ip.IsPrivate() {
		return "unknown"
	}
	if rpIndex.Load().contains(ip) {
		return "residential_proxy"
	}
	return "unknown"
}

// dcOrgKeywords are hosting/cloud brand names. They are deliberately narrow:
// matching one of these on an ASN/org name is strong evidence the IP belongs
// to a datacenter, not an eyeball ISP. Generic words like "cloud" are omitted
// to avoid false positives (many consumer ISPs brand products with "cloud").
var dcOrgKeywords = []string{
	"amazon", "aws", "microsoft", "azure", "google", "gcp",
	"digitalocean", "ovh", "hetzner", "linode", "akamai", "cloudflare",
	"fastly", "vultr", "scaleway", "alibaba", "alicloud", "tencent",
	"qcloud", "huawei cloud", "kingsoft", "ucloud", "oracle", "ibm cloud",
	"softlayer", "rackspace", "bytedance", "sakura", "colocation", "hosting",
	"datawagon", "leaseweb", "hivelocity", "contabo", "ionos", "gandi",
	"interserver", "servers.com", "ovhcloud", "2cloud", "zenlayer",
}

// OrgLooksDatacenter reports whether an ASN/organization name looks like a
// hosting / cloud provider. It is used as a heuristic tail so cloud IPs whose
// CIDR is not (yet) in the embedded table are still classified datacenter.
func OrgLooksDatacenter(org string) bool {
	o := strings.ToLower(org)
	for _, k := range DatacenterOrgKeywords() {
		if strings.Contains(o, k) {
			return true
		}
	}
	return false
}

// ParseCIDRList parses a CIDR list payload (one prefix per line; blank lines
// and '#' comments ignored; a comma starts a trailing note). Exported so data
// providers decode local/remote tables with exactly the embedded semantics.
func ParseCIDRList(raw []byte) []net.IPNet { return parseCIDRs(raw) }

// ParseKeywordList parses a keyword list (one keyword per line; blank lines
// and '#' comments ignored).
func ParseKeywordList(raw []byte) []string {
	var out []string
	for _, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if i := strings.IndexByte(line, ','); i >= 0 {
			line = strings.TrimSpace(line[:i])
		}
		line = strings.ToLower(strings.Trim(line, `"`))
		if line != "" {
			out = append(out, line)
		}
	}
	return out
}
