package demo

import (
	"reflect"
	"testing"
)

// The expected numbers were produced by release 0.5.0's generator with the same seed:
// random.Random(42) in Python 3, then getrandbits(32), randint and choice in this order.
func TestGeneratorRepeatsRelease050Sequence(t *testing.T) {
	g := newGenerator(42)
	words := []uint32{g.next(), g.next(), g.next(), g.next(), g.next()}
	if want := []uint32{2746317213, 478163327, 107420369, 3184935163, 1181241943}; !reflect.DeepEqual(words, want) {
		t.Fatalf("raw words: got %v, want %v", words, want)
	}

	g = newGenerator(42)
	var got []int
	for i := 0; i < 3; i++ {
		got = append(got, g.between(30, 85))
	}
	for i := 0; i < 3; i++ {
		got = append(got, g.between(0, 120))
	}
	for i := 0; i < 5; i++ {
		got = append(got, g.below(5))
	}
	if want := []int{70, 37, 31, 94, 35, 31, 1, 1, 0, 4, 0}; !reflect.DeepEqual(got, want) {
		t.Fatalf("bounded draws: got %v, want %v", got, want)
	}
}
