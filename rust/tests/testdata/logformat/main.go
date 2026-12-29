// Print log records with deterministic fields from the repository's Go logger.
// Timestamps are removed by the caller, elapsed times are compared verbatim.
package main

import (
	"encoding/json"
	"os"
	"strconv"
	"time"
	"unicode"

	"github.com/IrineSistiana/mosdns/v5/mlog"
	"go.uber.org/zap"
)

func main() {
	if len(os.Args) == 2 && os.Args[1] == "printable" {
		flags := make([]byte, unicode.MaxRune+1)
		for i := range flags {
			if strconv.IsPrint(rune(i)) {
				flags[i] = 1
			}
		}
		if _, err := os.Stdout.Write(flags); err != nil {
			panic(err)
		}
		return
	}
	var durations []time.Duration
	if err := json.NewDecoder(os.Stdin).Decode(&durations); err != nil {
		panic(err)
	}
	for _, format := range []string{"pretty", "console", "json"} {
		logger, err := mlog.NewLogger(mlog.LogConfig{Format: format, File: "stdout"})
		if err != nil {
			panic(err)
		}
		named := logger.Named("example")
		for _, d := range durations {
			named.Info("summary", zap.Duration("elapsed", d))
		}
		for _, c := range []uint16{0, 1, 2, 3, 4, 254, 255, 65001} {
			named.Info("summary", zap.Uint16("qclass", c))
		}
		for _, v := range []string{"\b\f", "\x00\t\n\r\x1f\"\\", "\\b\\f", "中文😀"} {
			named.Info("summary", zap.String("error", v))
		}
		if err := mlog.Close(logger); err != nil {
			panic(err)
		}
	}
}
