package congestion

import (
	"github.com/quic-go/quic-go/internal/monotime"
	"github.com/quic-go/quic-go/internal/protocol"
)

// Algorithm is a congestion control algorithm.
type Algorithm uint8

const (
	// AlgorithmNewReno is NewReno (RFC 9002).
	AlgorithmNewReno Algorithm = iota
	// AlgorithmPrague is Prague (draft-briscoe-iccrg-prague-congestion-control).
	AlgorithmPrague
)

// A SendAlgorithm performs congestion control
type SendAlgorithm interface {
	TimeUntilSend(bytesInFlight protocol.ByteCount) monotime.Time
	HasPacingBudget(now monotime.Time) bool
	OnPacketSent(sentTime monotime.Time, bytesInFlight protocol.ByteCount, packetNumber protocol.PacketNumber, bytes protocol.ByteCount, isRetransmittable bool)
	CanSend(bytesInFlight protocol.ByteCount) bool
	GetCongestionWindow() protocol.ByteCount
	// AckElicitingThreshold is the number of ack-eliciting packets that the peer should receive without sending an ACK
	AckElicitingThreshold() uint64
	MaybeExitSlowStart()
	// OnECNCongestionEvent is called when an ACK frame increases the CE count by newECNCE.
	OnECNCongestionEvent(largestAcked protocol.PacketNumber, newECNCE int64, eventTime monotime.Time)
	OnCongestionEvent(largestAcked protocol.PacketNumber, lostBytes protocol.ByteCount, priorInFlight protocol.ByteCount)
	OnSpuriousLoss(number protocol.PacketNumber)
	OnPacketAcked(number protocol.PacketNumber, ackedBytes protocol.ByteCount, priorInFlight protocol.ByteCount, eventTime monotime.Time)
	OnRetransmissionTimeout(packetsRetransmitted bool)
	SetMaxDatagramSize(protocol.ByteCount)
}
