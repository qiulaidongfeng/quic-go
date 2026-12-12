package congestion

import (
	"testing"
	"time"

	"github.com/quic-go/quic-go/internal/monotime"
	"github.com/quic-go/quic-go/internal/protocol"

	"github.com/stretchr/testify/require"
)

func TestMCCSenderForgetsNonRetransmittablePackets(t *testing.T) {
	b := NewMCCSender(protocol.InitialPacketSize, false)
	now := monotime.Now()

	for i := protocol.PacketNumber(0); i < 1000; i++ {
		b.OnPacketSent(now, 0, i, protocol.InitialPacketSize, false)
	}
	require.Empty(t, b.sentTimes)

	b.OnPacketSent(now, 0, 1000, protocol.InitialPacketSize, true)
	b.OnPacketSent(now, 0, 1001, protocol.InitialPacketSize, true)
	require.Len(t, b.sentTimes, 2)

	b.OnPacketAcked(1000, protocol.InitialPacketSize, 2*protocol.InitialPacketSize, now.Add(time.Millisecond))
	b.OnCongestionEvent(1001, protocol.InitialPacketSize, protocol.InitialPacketSize)
	require.Empty(t, b.sentTimes)
}
