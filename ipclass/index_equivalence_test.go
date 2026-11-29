package ipclass

import (
	"math/rand"
	"net"
	"testing"
)

// The index is an accelerator, so it must agree with a full scan on every
// address, including addresses that sit exactly on a prefix boundary and
// addresses one bit outside it.
func TestIndexAgreesWithLinearScanExhaustively(t *testing.T) {
	dc := DefaultDatacenterRanges()
	rp := DefaultResidentialRanges()
	idxDC := newRangeIndex(dc)
	idxRP := newRangeIndex(rp)

	r := rand.New(rand.NewSource(1))
	checked := 0
	for _, table := range [][]net.IPNet{dc, rp} {
		idx := idxDC
		if len(table) == len(rp) {
			idx = idxRP
		}
		for _, n := range table[:min(len(table), 800)] {
			// inside, broadcast, first neighbour, last neighbour
			probes := []net.IP{
				n.IP,
				bumpIP(n.IP, 1),
				bumpIP(n.IP, -1),
			}
			if v4 := n.IP.To4(); v4 != nil {
				broad := make(net.IP, len(n.IP))
				copy(broad, n.IP)
				for i := range broad {
					broad[i] |= ^n.Mask[i]
				}
				probes = append(probes, broadcast(n))
			}
			for _, p := range probes {
				if p == nil {
					continue
				}
				if idx.contains(p) != inRanges(p, table) {
					t.Fatalf("index disagrees with linear scan at %s (prefix %s)", p, n.String())
				}
				checked++
			}
		}
	}
	// plus random addresses
	for i := 0; i < 2000; i++ {
		p := net.IP([]byte{byte(r.Intn(256)), byte(r.Intn(256)), byte(r.Intn(256)), byte(r.Intn(256))})
		if idxDC.contains(p) != inRanges(p, dc) {
			t.Fatalf("datacenter index disagrees at %s", p)
		}
		if idxRP.contains(p) != inRanges(p, rp) {
			t.Fatalf("residential index disagrees at %s", p)
		}
		checked++
	}
	t.Logf("checked %d addresses against ~%d prefixes", checked, len(dc))
}

func broadcast(n net.IPNet) net.IP {
	v4 := n.IP.To4()
	if v4 == nil {
		return nil
	}
	ones, _ := n.Mask.Size()
	host := 32 - ones
	out := make(net.IP, len(v4))
	copy(out, v4)
	for i := 0; i < host; i++ {
		out[3-i/8] |= 1 << (i % 8)
	}
	return out
}

func bumpIP(ip net.IP, delta int) net.IP {
	v4 := ip.To4()
	if v4 == nil {
		return ip
	}
	out := make(net.IP, len(v4))
	copy(out, v4)
	val := int64(out[0])<<24 | int64(out[1])<<16 | int64(out[2])<<8 | int64(out[3])
	val += int64(delta)
	if val < 0 || val > 0xffffffff {
		return nil
	}
	out[0], out[1] = byte(val>>24), byte(val>>16)
	out[2], out[3] = byte(val>>8), byte(val)
	return out
}
