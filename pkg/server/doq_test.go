package server

import (
	"bytes"
	"io"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestWriteDoQResponseReleasesBuffer(t *testing.T) {
	var dst bytes.Buffer
	reader, writer := io.Pipe()
	require.NoError(t, reader.Close())
	defer writer.Close()
	for _, tc := range []struct {
		name    string
		writer  io.Writer
		wantErr error
	}{
		{"success", &dst, nil},
		{"failure", writer, io.ErrClosedPipe},
	} {
		t.Run(tc.name, func(t *testing.T) {
			reply := []byte("reply")
			released := 0
			err := writeDoQResponse(tc.writer, &reply, func(b *[]byte) {
				require.Same(t, &reply, b)
				released++
				clear(*b)
			})
			require.ErrorIs(t, err, tc.wantErr)
			require.Equal(t, 1, released)
			if tc.wantErr == nil {
				require.Equal(t, "reply", dst.String())
			}
		})
	}
}
