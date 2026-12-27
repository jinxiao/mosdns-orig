//go:build !linux || !amd64 || purego || race

package dnswire

func dotMask(name string) uint64 {
	var mask uint64
	for i := 0; i < len(name); i++ {
		switch name[i] {
		case '.':
			mask |= 1 << i
		case '\\':
			return 0
		}
	}
	return mask
}
