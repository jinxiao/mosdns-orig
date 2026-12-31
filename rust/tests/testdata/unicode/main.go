// Report the character sets accepted by the reference Go runtime. Run
// from rust/ via the go_unicode example after updating Go or regex.
package main

import (
	"encoding/json"
	"os"
	"regexp/syntax"
	"slices"
	"strings"
	"unicode"
)

type class struct {
	Aliases       []string
	Plain, Folded []rune
}

func ranges(pattern string) []rune {
	expr, err := syntax.Parse(pattern, syntax.Perl)
	if err != nil {
		panic(err)
	}
	switch expr.Op {
	case syntax.OpAnyChar:
		return []rune{0, unicode.MaxRune}
	case syntax.OpCharClass:
		return expr.Rune
	case syntax.OpLiteral:
		if len(expr.Rune) == 1 {
			return []rune{expr.Rune[0], expr.Rune[0]}
		}
	}
	panic(pattern)
}

func main() {
	if len(os.Args) == 2 && os.Args[1] == "-case" {
		var changes [][3]rune
		for c := rune(0); c <= unicode.MaxRune; c++ {
			if u, l := unicode.ToUpper(c), unicode.ToLower(c); u != c || l != c {
				changes = append(changes, [3]rune{c, u, l})
			}
		}
		if err := json.NewEncoder(os.Stdout).Encode(changes); err != nil {
			panic(err)
		}
		return
	}
	if len(os.Args) == 2 && os.Args[1] == "-fold" {
		var pairs [][2]rune
		for c := rune(0); c <= unicode.MaxRune; c++ {
			if next := unicode.SimpleFold(c); next != c {
				pairs = append(pairs, [2]rune{c, next})
			}
		}
		if err := json.NewEncoder(os.Stdout).Encode(pairs); err != nil {
			panic(err)
		}
		return
	}
	names := map[string]class{}
	add := func(name string) {
		pat := "\\p{" + name + "}"
		names[name] = class{[]string{name}, ranges(pat), ranges("(?i)" + pat)}
	}
	for name := range unicode.Scripts {
		add(name)
	}
	for name := range unicode.Categories {
		add(name)
	}
	for _, name := range []string{"Any", "ASCII", "Assigned"} {
		add(name)
	}
	for alias, name := range unicode.CategoryAliases {
		v := names[name]
		v.Aliases = append(v.Aliases, alias)
		names[name] = v
	}
	for name, v := range names {
		for i, s := range v.Aliases {
			v.Aliases[i] = strings.ToLower(strings.ReplaceAll(s, "_", ""))
		}
		slices.Sort(v.Aliases)
		v.Aliases = slices.Compact(v.Aliases)
		names[name] = v
	}
	if err := json.NewEncoder(os.Stdout).Encode(names); err != nil {
		panic(err)
	}
}
