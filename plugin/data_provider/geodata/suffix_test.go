package geodata

import (
	"fmt"
	"hash/maphash"
	"testing"
)

func TestSuffixCollision(t *testing.T) {
	// Select distinct names hashing to the final bucket to force wraparound.
	table := suffixTable{seed: maphash.MakeSeed(), buckets: make([]uint32, 4)}
	var names []string
	for i := 0; len(names) < 3; i++ {
		name := fmt.Sprintf("site%d.test", i)
		if table.index(maphash.String(table.seed, name)) == 3 {
			names = append(names, name)
		}
	}
	data := []byte{0}
	for _, name := range names[:2] {
		data = append(data, byte(len(name)))
		data = append(data, name...)
	}
	table.data = data
	table.insert(data, []byte(names[0]), 1)
	table.insert(data, []byte(names[1]), 2+len(names[0]))
	if !table.contains(names[0]) || !table.contains(names[1]) || table.contains(names[2]) {
		t.Fatal("collision changed membership")
	}
}
