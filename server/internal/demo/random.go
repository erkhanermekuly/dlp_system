package demo

import "math/bits"

// generator reproduces the number sequence of the generator release 0.5.0 seeded its demo data with
// (Mersenne Twister MT19937, integer seed), so the same seed gives the same devices, rules and
// incident states as before and the browser scenarios see a familiar picture.
type generator struct {
	state [624]uint32
	index int
}

func newGenerator(seed uint32) *generator {
	g := &generator{index: 624}
	mt := &g.state
	mt[0] = 19650218
	for i := 1; i < 624; i++ {
		mt[i] = 1812433253*(mt[i-1]^(mt[i-1]>>30)) + uint32(i)
	}
	// The seed is mixed in as a key of one word.
	i := 1
	for k := 624; k > 0; k-- {
		mt[i] = (mt[i] ^ ((mt[i-1] ^ (mt[i-1] >> 30)) * 1664525)) + seed
		if i++; i >= 624 {
			mt[0], i = mt[623], 1
		}
	}
	for k := 623; k > 0; k-- {
		mt[i] = (mt[i] ^ ((mt[i-1] ^ (mt[i-1] >> 30)) * 1566083941)) - uint32(i)
		if i++; i >= 624 {
			mt[0], i = mt[623], 1
		}
	}
	mt[0] = 0x80000000
	return g
}

func (g *generator) next() uint32 {
	mt := &g.state
	if g.index >= 624 {
		for i := 0; i < 624; i++ {
			y := mt[i]&0x80000000 | mt[(i+1)%624]&0x7fffffff
			mt[i] = mt[(i+397)%624] ^ (y >> 1)
			if y&1 != 0 {
				mt[i] ^= 0x9908b0df
			}
		}
		g.index = 0
	}
	y := mt[g.index]
	g.index++
	y ^= y >> 11
	y ^= (y << 7) & 0x9d2c5680
	y ^= (y << 15) & 0xefc60000
	return y ^ (y >> 18)
}

// below returns a number in [0, n) for 0 < n < 2^32: draws of just enough bits, repeated until one fits.
func (g *generator) below(n int) int {
	shift := 32 - bits.Len(uint(n))
	for {
		if value := int(g.next() >> shift); value < n {
			return value
		}
	}
}

// between returns a number in [low, high].
func (g *generator) between(low, high int) int { return low + g.below(high-low+1) }
