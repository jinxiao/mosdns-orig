// Report types that the Go reference knows by name or parses structurally.
package main

import (
	"encoding/json"
	"os"
	"slices"

	"github.com/miekg/dns"
)

func main() {
	var types []uint16
	for kind := range dns.TypeToRR {
		types = append(types, kind)
	}
	for kind := range dns.TypeToString {
		types = append(types, kind)
	}
	slices.Sort(types)
	if err := json.NewEncoder(os.Stdout).Encode([]any{slices.Compact(types), dns.TypeToString}); err != nil {
		panic(err)
	}
}
