package server

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
	"testing/iotest"
	"time"

	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"go.uber.org/zap/zaptest/observer"
)

func TestHTTPLogRedaction(t *testing.T) {
	const secret = "private"
	payload := []byte(secret)
	query := base64.RawURLEncoding.EncodeToString(payload)
	for _, tc := range []struct {
		method, header, reason string
		body                   io.Reader
	}{
		{"GET", secret, "failed to get client ip from header", nil},
		{"GET", "", "failed to unpack DNS message", nil},
		{"POST", "", "failed to unpack DNS message", bytes.NewReader(payload)},
		{"POST", "", "failed to read request body", iotest.ErrReader(errors.New(secret))},
		{secret, "", "unsupported method", nil},
	} {
		t.Run(tc.reason, func(t *testing.T) {
			var logs bytes.Buffer
			logger := zap.New(zapcore.NewCore(zapcore.NewJSONEncoder(zap.NewProductionEncoderConfig()), zapcore.AddSync(&logs), zap.WarnLevel))
			h := NewHttpHandler(nil, HttpHandlerOpts{Logger: logger, GetSrcIPFromHeader: "X-Forwarded-For"})
			req := httptest.NewRequest(tc.method, "/"+secret+"?dns="+query+"&key="+secret, tc.body)
			req.Header.Set("Content-Type", "application/dns-message")
			req.Header.Set("Accept", "application/dns-message")
			req.Header.Set("X-Forwarded-For", tc.header)
			w := httptest.NewRecorder()
			h.ServeHTTP(w, req)
			require.Equal(t, http.StatusBadRequest, w.Code)
			require.Contains(t, logs.String(), tc.reason)
			require.NotContains(t, logs.String(), secret)
			require.NotContains(t, logs.String(), query)
			require.NotContains(t, logs.String(), hex.EncodeToString(payload))
		})
	}
}

func TestUDPLogMetadataOnly(t *testing.T) {
	core, logs := observer.New(zap.WarnLevel)
	c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	require.NoError(t, err)
	defer c.Close()
	done := make(chan error, 1)
	go func() { done <- ServeUDP(c, nil, UDPServerOpts{Logger: zap.New(core)}) }()
	s, err := net.DialUDP("udp4", nil, c.LocalAddr().(*net.UDPAddr))
	require.NoError(t, err)
	defer s.Close()
	n, err := s.Write([]byte("private"))
	require.NoError(t, err)
	require.Eventually(t, func() bool { return logs.Len() > 0 }, 3*time.Second, 10*time.Millisecond)
	require.NoError(t, c.Close())
	select {
	case err := <-done:
		require.ErrorIs(t, err, net.ErrClosed)
	case <-time.After(3 * time.Second):
		t.Fatal("server failed to stop")
	}
	entries := logs.All()
	require.Len(t, entries, 1)
	require.Equal(t, "invalid msg", entries[0].Message)
	fields := entries[0].ContextMap()
	require.Len(t, fields, 2)
	require.EqualValues(t, n, fields["bytes"])
	require.Equal(t, "127.0.0.1", fields["client"])
}

func TestWriteLog(t *testing.T) {
	core, logs := observer.New(zap.WarnLevel)
	logger := zap.New(core)
	addr := netip.MustParseAddr("192.0.2.1")
	warnWriteError(logger, addr, fmt.Errorf("write: %w", net.ErrClosed))
	warnWriteError(logger, addr, context.Canceled)
	require.Zero(t, logs.Len())
	warnWriteError(logger, addr, errors.New("private"))
	require.Equal(t, 1, logs.Len())
	fields := logs.All()[0].ContextMap()
	require.Equal(t, "192.0.2.1", fields["client"])
	require.NotEmpty(t, fields["error_type"])
	require.NotContains(t, fmt.Sprint(fields), "private")
}
