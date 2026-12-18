package mlog

import (
	"encoding/base64"
	"encoding/json"
	"strconv"
	"time"

	"github.com/miekg/dns"
	"go.uber.org/zap/buffer"
	"go.uber.org/zap/zapcore"
)

var prettyBuffers = buffer.NewPool()

// prettyEncoder keeps the fields from Logger.With pre-encoded. EncodeEntry
// writes to a separate pooled buffer so concurrent calls can share the context.
type prettyEncoder struct {
	buf    *buffer.Buffer
	prefix string
}

func newPrettyEncoder() *prettyEncoder {
	return &prettyEncoder{buf: prettyBuffers.Get()}
}

func (e *prettyEncoder) Clone() zapcore.Encoder {
	child := newPrettyEncoder()
	child.buf.AppendBytes(e.buf.Bytes())
	child.prefix = e.prefix
	return child
}

func (e *prettyEncoder) EncodeEntry(ent zapcore.Entry, fields []zapcore.Field) (*buffer.Buffer, error) {
	line := newPrettyEncoder()
	line.prefix = e.prefix
	b := line.buf
	b.AppendTime(ent.Time, "2006-01-02 15:04:05.000")
	b.AppendString(" [")
	b.AppendString(ent.Level.CapitalString())
	b.AppendByte(']')
	if ent.LoggerName != "" {
		b.AppendString(" [")
		b.AppendString(prettyText(ent.LoggerName, false))
		b.AppendByte(']')
	}
	if ent.Message != "" {
		b.AppendByte(' ')
		b.AppendString(prettyText(ent.Message, true))
	}
	if ent.Caller.Defined {
		line.AddString("caller", ent.Caller.TrimmedPath())
	}
	b.AppendBytes(e.buf.Bytes())
	for i := range fields {
		fields[i].AddTo(line)
	}
	if ent.Stack != "" {
		line.AddString("stack", ent.Stack)
	}
	b.AppendByte('\n')
	return b, nil
}

// Keep each record on one line, including multi-line errors and DNS dumps.
func prettyText(s string, message bool) string {
	if s == "" {
		return `""`
	}
	for _, r := range s {
		if !strconv.IsPrint(r) || (!message && (r == ' ' || r == '=' || r == '"' || r == '\\')) {
			return strconv.Quote(s)
		}
	}
	return s
}

func (e *prettyEncoder) key(k string) *buffer.Buffer {
	e.buf.AppendByte(' ')
	e.buf.AppendString(prettyText(e.prefix+k, false))
	e.buf.AppendByte('=')
	return e.buf
}

func (e *prettyEncoder) AddString(k, v string) {
	switch k {
	case "qname":
		k = "domain"
	case "upstream_tag":
		k = "upstream"
	}
	e.key(k).AppendString(prettyText(v, false))
}

func (e *prettyEncoder) AddUint16(k string, v uint16) {
	var name string
	switch k {
	case "qtype":
		k, name = "type", dns.TypeToString[v]
	case "qclass":
		k, name = "class", dns.ClassToString[v]
	}
	if name != "" {
		e.key(k).AppendString(name)
		return
	}
	e.AddUint64(k, uint64(v))
}

func (e *prettyEncoder) AddInt64(k string, v int64) {
	if k == "rcode" {
		k = "status"
		if name := dns.RcodeToString[int(v)]; name != "" && int64(int(v)) == v {
			e.key(k).AppendString(name)
			return
		}
	}
	e.key(k).AppendInt(v)
}

func (e *prettyEncoder) AddDuration(k string, v time.Duration) { e.key(k).AppendString(v.String()) }
func (e *prettyEncoder) AddTime(k string, v time.Time)         { e.key(k).AppendTime(v, time.RFC3339Nano) }
func (e *prettyEncoder) AddBool(k string, v bool)              { e.key(k).AppendBool(v) }
func (e *prettyEncoder) AddInt(k string, v int)                { e.AddInt64(k, int64(v)) }
func (e *prettyEncoder) AddInt32(k string, v int32)            { e.AddInt64(k, int64(v)) }
func (e *prettyEncoder) AddInt16(k string, v int16)            { e.AddInt64(k, int64(v)) }
func (e *prettyEncoder) AddInt8(k string, v int8)              { e.AddInt64(k, int64(v)) }
func (e *prettyEncoder) AddUint64(k string, v uint64)          { e.key(k).AppendUint(v) }
func (e *prettyEncoder) AddUint32(k string, v uint32)          { e.AddUint64(k, uint64(v)) }
func (e *prettyEncoder) AddUint8(k string, v uint8)            { e.AddUint64(k, uint64(v)) }
func (e *prettyEncoder) AddUint(k string, v uint)              { e.AddUint64(k, uint64(v)) }
func (e *prettyEncoder) AddUintptr(k string, v uintptr)        { e.AddUint64(k, uint64(v)) }
func (e *prettyEncoder) AddFloat64(k string, v float64)        { e.key(k).AppendFloat(v, 64) }
func (e *prettyEncoder) AddFloat32(k string, v float32)        { e.key(k).AppendFloat(float64(v), 32) }
func (e *prettyEncoder) AddComplex128(k string, v complex128) {
	e.key(k).AppendString(strconv.FormatComplex(v, 'g', -1, 128))
}
func (e *prettyEncoder) AddComplex64(k string, v complex64) {
	e.key(k).AppendString(strconv.FormatComplex(complex128(v), 'g', -1, 64))
}
func (e *prettyEncoder) AddBinary(k string, v []byte) {
	e.AddString(k, base64.StdEncoding.EncodeToString(v))
}
func (e *prettyEncoder) AddByteString(k string, v []byte) { e.AddString(k, string(v)) }

func (e *prettyEncoder) OpenNamespace(k string) { e.prefix += k + "." }

func (e *prettyEncoder) AddObject(k string, v zapcore.ObjectMarshaler) error {
	child := *e
	child.OpenNamespace(k)
	return v.MarshalLogObject(&child)
}

func (e *prettyEncoder) AddArray(k string, v zapcore.ArrayMarshaler) error {
	m := zapcore.NewMapObjectEncoder()
	if err := m.AddArray(k, v); err != nil {
		return err
	}
	return e.AddReflected(k, m.Fields[k])
}

func (e *prettyEncoder) AddReflected(k string, v any) error {
	data, err := json.Marshal(v)
	if err != nil {
		return err
	}
	e.key(k).AppendBytes(data)
	return nil
}
