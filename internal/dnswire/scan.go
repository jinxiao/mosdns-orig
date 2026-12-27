package dnswire

//go:generate sh zero/generate.sh

// scanName returns the root label offset, or zero for the general decoder.
// Only letters, digits, hyphens and underscores take the direct copy path.
func scanName(wire []byte) int {
	for i := 0; i < len(wire); {
		n := int(wire[i])
		if n == 0 {
			return i
		}
		end := i + 1 + n
		if n > 63 || end >= len(wire) {
			return 0
		}
		for _, c := range wire[i+1 : end] {
			if (c|32)-'a' > 25 && c-'0' > 9 && c != '-' && c != '_' {
				return 0
			}
		}
		i = end
	}
	return 0
}
