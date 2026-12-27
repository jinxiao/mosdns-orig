//go:build !purego && !race

package dnswire

//go:noescape
func dotMask(name string) uint64
