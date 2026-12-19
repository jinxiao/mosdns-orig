package transport

import (
	"testing"

	"golang.org/x/sys/windows"
)

func TestWinsockOversizeKeepsSocket(t *testing.T) {
	checkUDPOversize(t, windows.WSAEMSGSIZE)
}
