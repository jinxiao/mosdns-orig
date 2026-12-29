// Report types that the Go reference knows by name or parses structurally.
package main

import (
	"encoding/json"
	"os"
	"slices"

	"github.com/miekg/dns"
)

func main() {
	var types, decoders []uint16
	for kind := range dns.TypeToRR {
		decoders = append(decoders, kind)
		types = append(types, kind)
	}
	for kind := range dns.TypeToString {
		types = append(types, kind)
	}
	slices.Sort(types)
	slices.Sort(decoders)
	if err := json.NewEncoder(os.Stdout).Encode([]any{slices.Compact(types), dns.TypeToString, decoders}); err != nil {
		panic(err)
	}
}
