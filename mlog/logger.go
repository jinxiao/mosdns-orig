/*
 * Copyright (C) 2020-2022, IrineSistiana
 *
 * This file is part of mosdns.
 *
 * mosdns is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * mosdns is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program.  If not, see <https://www.gnu.org/licenses/>.
 */

package mlog

import (
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"time"

	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
)

type LogConfig struct {
	Level      string          `yaml:"level"`
	File       string          `yaml:"file"`
	Format     string          `yaml:"format"`
	Production bool            `yaml:"production"`
	Rotation   RotationConfig  `yaml:"rotation"`
	Buffer     BufferConfig    `yaml:"buffer"`
	Sampling   *SamplingConfig `yaml:"sampling"`
}

type RotationConfig struct {
	Enabled    bool `yaml:"enabled"`
	MaxSize    int  `yaml:"max_size"` // MiB
	MaxBackups int  `yaml:"max_backups"`
	MaxAge     int  `yaml:"max_age"` // days
	Compress   bool `yaml:"compress"`
}

type BufferConfig struct {
	Enabled       bool          `yaml:"enabled"`
	Size          int           `yaml:"size"` // KiB
	FlushInterval time.Duration `yaml:"flush_interval"`
}

type SamplingConfig struct {
	Enabled    bool `yaml:"enabled"`
	Initial    int  `yaml:"initial"`
	Thereafter int  `yaml:"thereafter"`
}

var (
	stderr = zapcore.Lock(os.Stderr)
	lvl    = zap.NewAtomicLevelAt(zap.InfoLevel)
	l      = zap.New(zapcore.NewCore(newPrettyEncoder(), stderr, lvl))
	s      = l.Sugar()

	nop = zap.NewNop()
)

// Validate performs the same checks as NewLogger without opening any files.
func (lc LogConfig) Validate() error {
	_, err := lc.prepare()
	return err
}

func (lc *LogConfig) prepare() (zapcore.Level, error) {
	level, err := zapcore.ParseLevel(lc.Level)
	if err != nil {
		return 0, fmt.Errorf("invalid log level: %w", err)
	}
	switch lc.Format {
	case "":
		lc.Format = "pretty"
		if lc.Production {
			lc.Format = "json"
		}
	case "pretty", "console", "json":
	default:
		return 0, fmt.Errorf("invalid log.format %q: expected pretty, console or json", lc.Format)
	}
	r, b := &lc.Rotation, &lc.Buffer
	if (r.Enabled || b.Enabled) && (lc.File == "" || lc.File == "stderr" || lc.File == "stdout" || strings.Contains(lc.File, "://")) {
		return 0, errors.New("log.rotation and log.buffer require a local log.file path")
	}
	if r.MaxSize < 0 || r.MaxSize > 1<<20 || r.MaxBackups < 0 || r.MaxAge < 0 || r.MaxAge > 36500 {
		return 0, errors.New("invalid log.rotation: max_size must be 0..1048576 MiB, max_backups non-negative and max_age 0..36500 days")
	}
	if r.MaxSize == 0 {
		r.MaxSize = 5
	}
	if r.MaxBackups == 0 {
		r.MaxBackups = 2
	}
	if b.Size < 0 || b.Size > 65536 || (b.FlushInterval != 0 && b.FlushInterval < time.Millisecond) {
		return 0, errors.New("invalid log.buffer: size must be 0..65536 KiB and flush_interval at least 1ms (or 0 for default)")
	}
	if b.Size == 0 {
		b.Size = 64
	}
	if b.FlushInterval == 0 {
		b.FlushInterval = time.Second
	}
	if b.Enabled && r.Enabled && int64(b.Size) > int64(r.MaxSize)*1024 {
		return 0, errors.New("log.buffer.size exceeds log.rotation.max_size")
	}
	sampling := SamplingConfig{Enabled: true}
	if lc.Sampling != nil {
		sampling = *lc.Sampling
	}
	if sampling.Initial < 0 || sampling.Thereafter < 0 {
		return 0, errors.New("log.sampling.initial and thereafter must be non-negative")
	}
	if sampling.Initial == 0 {
		sampling.Initial = 10
	}
	if sampling.Thereafter == 0 {
		sampling.Thereafter = 100
	}
	lc.Sampling = &sampling
	return level, nil
}

// NewLogger returns a Zap logger. The owner must call Close after all users stop.
func NewLogger(lc LogConfig) (*zap.Logger, error) {
	level, err := lc.prepare()
	if err != nil {
		return nil, err
	}
	out, closeOutput, err := openOutput(lc)
	if err != nil {
		return nil, fmt.Errorf("open log file: %w", err)
	}
	var enc zapcore.Encoder
	switch lc.Format {
	case "pretty":
		enc = newPrettyEncoder()
	case "json":
		enc = zapcore.NewJSONEncoder(zap.NewProductionEncoderConfig())
	case "console":
		enc = zapcore.NewConsoleEncoder(zap.NewDevelopmentEncoderConfig())
	}
	core := &ownedCore{Core: zapcore.NewCore(enc, out, level), close: sync.OnceValue(closeOutput)}
	if cfg := lc.Sampling; cfg.Enabled && level <= zap.ErrorLevel {
		core.sampled = zapcore.NewSamplerWithOptions(core.Core, time.Second, cfg.Initial, cfg.Thereafter)
	}
	return zap.New(core), nil
}

type ownedCore struct {
	zapcore.Core
	sampled zapcore.Core
	close   func() error
}

// Share one sampler across plugins. Do not sample query summaries or fatal logs.
func (c *ownedCore) Check(ent zapcore.Entry, ce *zapcore.CheckedEntry) *zapcore.CheckedEntry {
	if c.sampled != nil && (ent.Level == zap.WarnLevel || ent.Level == zap.ErrorLevel) {
		return c.sampled.Check(ent, ce)
	}
	return c.Core.Check(ent, ce)
}

func (c *ownedCore) With(fields []zapcore.Field) zapcore.Core {
	child := *c
	child.Core = c.Core.With(fields)
	if c.sampled != nil {
		child.sampled = c.sampled.With(fields)
	}
	return &child
}

// Close flushes pending records and releases resources. Call it once per logger
// family, after all named and contextual child loggers have stopped.
func Close(logger *zap.Logger) error {
	if c, ok := logger.Core().(*ownedCore); ok {
		return c.close()
	}
	return nil
}

// L is a global logger.
func L() *zap.Logger {
	return l
}

// SetLevel sets the log level for the global logger.
func SetLevel(l zapcore.Level) {
	lvl.SetLevel(l)
}

// S is a global logger.
func S() *zap.SugaredLogger {
	return s
}

// Nop is a logger that never writes out logs.
func Nop() *zap.Logger {
	return nop
}
