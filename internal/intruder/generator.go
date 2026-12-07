package intruder

import "fmt"

// AttackType selects how payload sets map onto positions.
type AttackType string

const (
	// Sniper puts one set through each position in turn; other positions
	// keep their default. Total = positions × len(set).
	Sniper AttackType = "sniper"
	// BatteringRam puts one set into every position at once.
	BatteringRam AttackType = "battering_ram"
	// Pitchfork advances all sets in lockstep (len = shortest set).
	Pitchfork AttackType = "pitchfork"
	// ClusterBomb tries every combination of all sets.
	ClusterBomb AttackType = "cluster_bomb"
)

const (
	maxPayloadsPerSet = 50_000_000
	// MaxRequests caps an attack so a cluster bomb cannot be unbounded.
	MaxRequests = 10_000_000
)

// Generator turns a flat request index into the payload value for each
// position, without materialising any list.
type Generator struct {
	attack    AttackType
	positions int
	sets      []PayloadSource
	total     int64

	// clusterRadix[i] = len(sets[i]); used for mixed-radix decoding.
	clusterRadix []int64
}

// NewGenerator validates the sets against the attack type and template and
// computes the total request count.
func NewGenerator(attack AttackType, positions int, sets []PayloadSource) (*Generator, error) {
	if positions == 0 {
		return nil, fmt.Errorf("no payload positions marked (wrap text in %s%s)", Marker, Marker)
	}
	if len(sets) == 0 {
		return nil, fmt.Errorf("no payload sets configured")
	}
	g := &Generator{attack: attack, positions: positions, sets: sets}
	switch attack {
	case Sniper:
		// One set, reused for each position.
		g.total = int64(positions) * sets[0].Len()
	case BatteringRam:
		g.total = sets[0].Len()
	case Pitchfork:
		if len(sets) < positions {
			return nil, fmt.Errorf("pitchfork needs one payload set per position: %d positions, %d sets", positions, len(sets))
		}
		min := sets[0].Len()
		for i := 1; i < positions; i++ {
			if l := sets[i].Len(); l < min {
				min = l
			}
		}
		g.total = min
	case ClusterBomb:
		if len(sets) < positions {
			return nil, fmt.Errorf("cluster bomb needs one payload set per position: %d positions, %d sets", positions, len(sets))
		}
		g.total = 1
		for i := 0; i < positions; i++ {
			l := sets[i].Len()
			g.clusterRadix = append(g.clusterRadix, l)
			g.total *= l
			if l == 0 {
				g.total = 0
			}
			if g.total > MaxRequests {
				return nil, fmt.Errorf("cluster bomb would send over %d requests; use fewer or smaller payload sets", MaxRequests)
			}
		}
	default:
		return nil, fmt.Errorf("unknown attack type %q", attack)
	}
	if g.total == 0 {
		return nil, fmt.Errorf("the payload sets produce no requests")
	}
	if g.total > MaxRequests {
		return nil, fmt.Errorf("attack would send %d requests, over the %d limit", g.total, MaxRequests)
	}
	return g, nil
}

// Total is the number of requests the attack will send.
func (g *Generator) Total() int64 { return g.total }

// Payloads returns the payload value for each position at request index i.
// The returned slice has one entry per marked position.
func (g *Generator) Payloads(i int64) []string {
	out := make([]string, g.positions)
	switch g.attack {
	case Sniper:
		// Which position is being fuzzed, and with which payload.
		set := g.sets[0]
		n := set.Len()
		pos := int(i / n)
		val := set.At(i % n)
		for p := range out {
			if p == pos {
				out[p] = val
			} else {
				out[p] = sentinelDefault // replaced by the template default
			}
		}
	case BatteringRam:
		v := g.sets[0].At(i)
		for p := range out {
			out[p] = v
		}
	case Pitchfork:
		for p := range out {
			out[p] = g.sets[p].At(i)
		}
	case ClusterBomb:
		// Mixed-radix: least-significant position advances fastest.
		rem := i
		for p := g.positions - 1; p >= 0; p-- {
			radix := g.clusterRadix[p]
			out[p] = g.sets[p].At(rem % radix)
			rem /= radix
		}
	}
	return out
}

// sentinelDefault marks a Sniper position that should keep its template
// default. Render treats it specially.
const sentinelDefault = "\x00__wsw_default__\x00"

// RenderPayloads maps Sniper's sentinel back to the template default.
func (g *Generator) RenderPayloads(t *Template, i int64) (sent []string, rendered string) {
	raw := g.Payloads(i)
	defs := t.Defaults()
	sent = make([]string, len(raw))
	for p, v := range raw {
		if v == sentinelDefault {
			if p < len(defs) {
				sent[p] = defs[p]
			}
		} else {
			sent[p] = v
		}
	}
	return sent, t.Render(sent)
}
