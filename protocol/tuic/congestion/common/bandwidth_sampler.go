package common

import (
	"math"
	"time"

	"github.com/daeuniverse/quic-go/congestion"
)

const (
	invalidRelTimeNs                   = int64(math.MinInt64)
	defaultConnectionStateMapQueueSize = 256
	defaultCandidatesBufferSize        = 256
	idleShrinkCooldownNs               = int64(5 * time.Second)
)

type RoundTripCount uint64

// SendTimeState is a subset of ConnectionStateOnSentPacket returned to the
// caller when a packet is acked or lost.
type SendTimeState struct {
	IsValid         bool
	IsAppLimited    bool
	TotalBytesSent  congestion.ByteCount
	TotalBytesAcked congestion.ByteCount
	TotalBytesLost  congestion.ByteCount
	BytesInFlight   congestion.ByteCount
	// Size of the packet itself (used by BBRv3's InflightAtLoss computation).
	Size congestion.ByteCount
}

func newSendTimeState(
	isAppLimited bool,
	totalBytesSent congestion.ByteCount,
	totalBytesAcked congestion.ByteCount,
	totalBytesLost congestion.ByteCount,
	bytesInFlight congestion.ByteCount,
) SendTimeState {
	return SendTimeState{
		IsValid:         true,
		IsAppLimited:    isAppLimited,
		TotalBytesSent:  totalBytesSent,
		TotalBytesAcked: totalBytesAcked,
		TotalBytesLost:  totalBytesLost,
		BytesInFlight:   bytesInFlight,
	}
}

type extraAckedEvent struct {
	extraAcked congestion.ByteCount
	bytesAcked congestion.ByteCount
	timeDelta  time.Duration
	round      RoundTripCount
}

func maxExtraAckedEventFunc(a, b extraAckedEvent) int {
	if a.extraAcked > b.extraAcked {
		return 1
	} else if a.extraAcked < b.extraAcked {
		return -1
	}
	return 0
}

type bandwidthSample struct {
	bandwidth   Bandwidth
	rtt         time.Duration
	sendRate    Bandwidth
	stateAtSend SendTimeState
}

func newBandwidthSample() bandwidthSample {
	return bandwidthSample{
		sendRate: InfBandwidth,
	}
}

// MaxAckHeightTracker tracks the degree of ACK aggregation ("ack height").
type MaxAckHeightTracker struct {
	maxAckHeightFilter               *WindowedFilter[extraAckedEvent, RoundTripCount]
	aggregationEpochStartTime        time.Time
	aggregationEpochBytes            congestion.ByteCount
	lastSentPacketNumberBeforeEpoch  congestion.PacketNumber
	numAckAggregationEpochs          uint64
	ackAggregationBandwidthThreshold float64
}

func NewMaxAckHeightTracker(windowLength RoundTripCount) *MaxAckHeightTracker {
	return &MaxAckHeightTracker{
		maxAckHeightFilter:               NewWindowedFilter(windowLength, maxExtraAckedEventFunc),
		lastSentPacketNumberBeforeEpoch:  InvalidPacketNumber,
		ackAggregationBandwidthThreshold: 1.0,
	}
}

func (m *MaxAckHeightTracker) Get() congestion.ByteCount {
	return m.maxAckHeightFilter.GetBest().extraAcked
}

func (m *MaxAckHeightTracker) Update(
	bandwidthEstimate Bandwidth,
	isNewMaxBandwidth bool,
	roundTripCount RoundTripCount,
	lastSentPacketNumber congestion.PacketNumber,
	lastAckedPacketNumber congestion.PacketNumber,
	ackTime time.Time,
	bytesAcked congestion.ByteCount,
) congestion.ByteCount {
	if m.aggregationEpochStartTime.IsZero() {
		m.aggregationEpochBytes = bytesAcked
		m.aggregationEpochStartTime = ackTime
		m.lastSentPacketNumberBeforeEpoch = lastSentPacketNumber
		m.numAckAggregationEpochs++
		return 0
	}

	aggregationDelta := ackTime.Sub(m.aggregationEpochStartTime)
	expectedBytesAcked := BytesFromBandwidthAndTimeDelta(bandwidthEstimate, aggregationDelta)
	if m.aggregationEpochBytes <= congestion.ByteCount(m.ackAggregationBandwidthThreshold*float64(expectedBytesAcked)) {
		m.aggregationEpochBytes = bytesAcked
		m.aggregationEpochStartTime = ackTime
		m.lastSentPacketNumberBeforeEpoch = lastSentPacketNumber
		m.numAckAggregationEpochs++
		return 0
	}

	m.aggregationEpochBytes += bytesAcked

	extraBytesAcked := m.aggregationEpochBytes - expectedBytesAcked
	newEvent := extraAckedEvent{
		extraAcked: extraBytesAcked,
		bytesAcked: m.aggregationEpochBytes,
		timeDelta:  aggregationDelta,
		round:      roundTripCount,
	}
	m.maxAckHeightFilter.Update(newEvent, roundTripCount)
	return extraBytesAcked
}

func (m *MaxAckHeightTracker) Reset(newHeight congestion.ByteCount, newTime RoundTripCount) {
	newEvent := extraAckedEvent{
		extraAcked: newHeight,
		round:      newTime,
	}
	m.maxAckHeightFilter.Reset(newEvent, newTime)
}

func (m *MaxAckHeightTracker) SetAckAggregationBandwidthThreshold(threshold float64) {
	m.ackAggregationBandwidthThreshold = threshold
}

// ackPoint represents a point on the ack line using relative monotonic
// nanoseconds (pointer-free noscan storage).
type ackPoint struct {
	ackTimeNs       int64
	totalBytesAcked congestion.ByteCount
}

// recentAckPoints maintains the most recent 2 ack points at distinct times.
type recentAckPoints struct {
	ackPoints [2]ackPoint
}

func (r *recentAckPoints) Update(ackTimeNs int64, totalBytesAcked congestion.ByteCount) {
	if r.ackPoints[1].ackTimeNs == invalidRelTimeNs || ackTimeNs < r.ackPoints[1].ackTimeNs {
		r.ackPoints[1].ackTimeNs = ackTimeNs
	} else if ackTimeNs > r.ackPoints[1].ackTimeNs {
		r.ackPoints[0] = r.ackPoints[1]
		r.ackPoints[1].ackTimeNs = ackTimeNs
	}

	r.ackPoints[1].totalBytesAcked = totalBytesAcked
}

func (r *recentAckPoints) Clear() {
	r.ackPoints[0] = ackPoint{ackTimeNs: invalidRelTimeNs}
	r.ackPoints[1] = ackPoint{ackTimeNs: invalidRelTimeNs}
}

func (r *recentAckPoints) MostRecentPoint() *ackPoint {
	return &r.ackPoints[1]
}

func (r *recentAckPoints) LessRecentPoint() *ackPoint {
	if r.ackPoints[0].totalBytesAcked != 0 {
		return &r.ackPoints[0]
	}
	return &r.ackPoints[1]
}

// ConnectionStateOnSentPacket represents the connection state snapshot at the
// moment a packet was sent. All timestamps are stored as int64 nanoseconds
// relative to BandwidthSampler.baseTime so the struct is pointer-free (noscan).
type ConnectionStateOnSentPacket struct {
	SentTimeNs                      int64
	Size                            congestion.ByteCount
	totalBytesSentAtLastAckedPacket congestion.ByteCount
	lastAckedPacketSentTimeNs       int64
	lastAckedPacketAckTimeNs        int64
	SendTimeState                   SendTimeState
}

func newConnectionStateOnSentPacket(
	sentTimeNs int64,
	size congestion.ByteCount,
	bytesInFlight congestion.ByteCount,
	sampler *BandwidthSampler,
) ConnectionStateOnSentPacket {
	return ConnectionStateOnSentPacket{
		SentTimeNs:                      sentTimeNs,
		Size:                            size,
		totalBytesSentAtLastAckedPacket: sampler.totalBytesSentAtLastAckedPacket,
		lastAckedPacketSentTimeNs:       sampler.lastAckedPacketSentTimeNs,
		lastAckedPacketAckTimeNs:        sampler.lastAckedPacketAckTimeNs,
		SendTimeState: newSendTimeState(
			sampler.isAppLimited,
			sampler.totalBytesSent,
			sampler.totalBytesAcked,
			sampler.totalBytesLost,
			bytesInFlight,
		),
	}
}

type CongestionEventSample struct {
	SampleMaxBandwidth  Bandwidth
	SampleIsAppLimited  bool
	SampleRtt           time.Duration
	SampleMaxInflight   congestion.ByteCount
	LastPacketSendState SendTimeState
	LostSendStates      []SendTimeState
	ExtraAcked          congestion.ByteCount
}

func newCongestionEventSample() CongestionEventSample {
	return CongestionEventSample{
		SampleRtt: InfRTT,
	}
}

// BandwidthSampler tracks sent and acknowledged packets and outputs delivery
// rate and RTT samples shared by BBRv1 and BBRv3 congestion controllers.
type BandwidthSampler struct {
	totalBytesSent                  congestion.ByteCount
	totalBytesAcked                 congestion.ByteCount
	totalBytesLost                  congestion.ByteCount
	totalBytesSentAtLastAckedPacket congestion.ByteCount

	baseTime    time.Time
	hasBaseTime bool

	lastAckedPacketSentTimeNs int64
	lastAckedPacketAckTimeNs  int64
	lastAckedPacketAckTime    time.Time

	lastSentPacket       congestion.PacketNumber
	lastAckedPacket      congestion.PacketNumber
	isAppLimited         bool
	endOfAppLimitedPhase congestion.PacketNumber

	connectionStateMap *PacketNumberIndexedQueue[ConnectionStateOnSentPacket]
	lastHighUtilNs     int64

	recentAckPoints recentAckPoints
	a0Candidates    RingBuffer[ackPoint]

	maxAckHeightTracker              *MaxAckHeightTracker
	totalBytesAckedAfterLastAckEvent congestion.ByteCount
	overestimateAvoidance            bool

	// Reusable scratch buffer for LostSendStates across OnCongestionEvent calls.
	lostSendStatesBuf []SendTimeState
}

func (b *BandwidthSampler) toRelNs(t time.Time) int64 {
	if t.IsZero() {
		return invalidRelTimeNs
	}
	if !b.hasBaseTime {
		b.baseTime = t
		b.hasBaseTime = true
		return 0
	}
	return int64(t.Sub(b.baseTime))
}

func NewBandwidthSampler(maxAckHeightTrackerWindowLength RoundTripCount) *BandwidthSampler {
	var ackTracker *MaxAckHeightTracker
	if maxAckHeightTrackerWindowLength > 0 {
		ackTracker = NewMaxAckHeightTracker(maxAckHeightTrackerWindowLength)
	}
	b := &BandwidthSampler{
		maxAckHeightTracker:       ackTracker,
		connectionStateMap:        NewPacketNumberIndexedQueue[ConnectionStateOnSentPacket](defaultConnectionStateMapQueueSize),
		lastSentPacket:            InvalidPacketNumber,
		lastAckedPacket:           InvalidPacketNumber,
		endOfAppLimitedPhase:      InvalidPacketNumber,
		lastAckedPacketSentTimeNs: invalidRelTimeNs,
		lastAckedPacketAckTimeNs:  invalidRelTimeNs,
		lastHighUtilNs:            invalidRelTimeNs,
	}
	b.recentAckPoints.Clear()
	return b
}

func (b *BandwidthSampler) GetConnectionStateEntry(pn congestion.PacketNumber) *ConnectionStateOnSentPacket {
	return b.connectionStateMap.GetEntry(pn)
}

func (b *BandwidthSampler) LastAckedPacketAckTimeNs() int64 {
	return b.lastAckedPacketAckTimeNs
}

func (b *BandwidthSampler) MaxAckHeight() congestion.ByteCount {
	if b.maxAckHeightTracker == nil {
		return 0
	}
	return b.maxAckHeightTracker.Get()
}

func (b *BandwidthSampler) ResetMaxAckHeightTracker(newHeight congestion.ByteCount, newTime RoundTripCount) {
	if b.maxAckHeightTracker == nil {
		return
	}
	b.maxAckHeightTracker.Reset(newHeight, newTime)
}

func (b *BandwidthSampler) EnableOverestimateAvoidance() {
	if b.overestimateAvoidance {
		return
	}
	b.overestimateAvoidance = true
	b.a0Candidates.Init(defaultCandidatesBufferSize)
	if b.maxAckHeightTracker != nil {
		b.maxAckHeightTracker.SetAckAggregationBandwidthThreshold(2.0)
	}
}

func (b *BandwidthSampler) OnPacketSent(
	sentTime time.Time,
	packetNumber congestion.PacketNumber,
	bytes congestion.ByteCount,
	bytesInFlight congestion.ByteCount,
	isRetransmittable bool,
) {
	b.lastSentPacket = packetNumber

	if !isRetransmittable {
		return
	}

	b.totalBytesSent += bytes

	sentTimeNs := b.toRelNs(sentTime)
	if bytesInFlight == 0 {
		b.RemoveAllObsoletePackets(sentTime)
		b.lastAckedPacketAckTimeNs = sentTimeNs
		b.lastAckedPacketAckTime = sentTime
		if b.overestimateAvoidance {
			b.recentAckPoints.Clear()
			b.recentAckPoints.Update(sentTimeNs, b.totalBytesAcked)
			b.a0Candidates.Clear()
			b.a0Candidates.PushBack(*b.recentAckPoints.MostRecentPoint())
		}
		b.totalBytesSentAtLastAckedPacket = b.totalBytesSent
		b.lastAckedPacketSentTimeNs = sentTimeNs
	}

	b.connectionStateMap.Emplace(packetNumber, newConnectionStateOnSentPacket(
		sentTimeNs,
		bytes,
		bytesInFlight+bytes,
		b,
	))
	if sentTimeNs != invalidRelTimeNs {
		ringCap := len(b.connectionStateMap.entries.ring)
		ringLen := b.connectionStateMap.entries.Len()
		if ringLen > defaultConnectionStateMapQueueSize || (ringCap > defaultConnectionStateMapQueueSize && ringLen*8 > ringCap) {
			b.lastHighUtilNs = sentTimeNs
		}
	}
}

func (b *BandwidthSampler) OnCongestionEvent(
	ackTime time.Time,
	ackedPackets []congestion.AckedPacketInfo,
	lostPackets []congestion.LostPacketInfo,
	maxBandwidth Bandwidth,
	estBandwidthUpperBound Bandwidth,
	roundTripCount RoundTripCount,
) CongestionEventSample {
	eventSample := newCongestionEventSample()

	var lastLostPacketSendState SendTimeState
	b.lostSendStatesBuf = b.lostSendStatesBuf[:0]

	for _, p := range lostPackets {
		sendState := b.OnPacketLost(p.PacketNumber, p.BytesLost)
		if sendState.IsValid {
			lastLostPacketSendState = sendState
			b.lostSendStatesBuf = append(b.lostSendStatesBuf, sendState)
		}
	}

	if len(ackedPackets) == 0 {
		eventSample.LastPacketSendState = lastLostPacketSendState
		eventSample.LostSendStates = b.lostSendStatesBuf
		return eventSample
	}

	var lastAckedPacketSendState SendTimeState

	for _, p := range ackedPackets {
		sample := b.onPacketAcknowledged(ackTime, p.PacketNumber)
		if !sample.stateAtSend.IsValid {
			continue
		}

		lastAckedPacketSendState = sample.stateAtSend

		if sample.rtt != 0 {
			eventSample.SampleRtt = min(eventSample.SampleRtt, sample.rtt)
		}
		if sample.bandwidth > eventSample.SampleMaxBandwidth {
			eventSample.SampleMaxBandwidth = sample.bandwidth
			eventSample.SampleIsAppLimited = sample.stateAtSend.IsAppLimited
		}
		inflightSample := b.totalBytesAcked - lastAckedPacketSendState.TotalBytesAcked
		if inflightSample > eventSample.SampleMaxInflight {
			eventSample.SampleMaxInflight = inflightSample
		}
	}

	if !lastLostPacketSendState.IsValid {
		eventSample.LastPacketSendState = lastAckedPacketSendState
	} else if !lastAckedPacketSendState.IsValid {
		eventSample.LastPacketSendState = lastLostPacketSendState
	} else {
		if lostPackets[len(lostPackets)-1].PacketNumber > ackedPackets[len(ackedPackets)-1].PacketNumber {
			eventSample.LastPacketSendState = lastLostPacketSendState
		} else {
			eventSample.LastPacketSendState = lastAckedPacketSendState
		}
	}

	isNewMaxBandwidth := eventSample.SampleMaxBandwidth > maxBandwidth
	maxBandwidth = max(maxBandwidth, eventSample.SampleMaxBandwidth)

	eventSample.ExtraAcked = b.onAckEventEnd(min(estBandwidthUpperBound, maxBandwidth), isNewMaxBandwidth, roundTripCount)
	eventSample.LostSendStates = b.lostSendStatesBuf

	return eventSample
}

func (b *BandwidthSampler) OnPacketLost(packetNumber congestion.PacketNumber, bytesLost congestion.ByteCount) (s SendTimeState) {
	b.totalBytesLost += bytesLost
	if sentPacketPointer := b.connectionStateMap.GetEntry(packetNumber); sentPacketPointer != nil {
		sentPacketToSendTimeState(sentPacketPointer, &s)
	}
	return s
}

func (b *BandwidthSampler) OnAppLimited() {
	b.isAppLimited = true
	b.endOfAppLimitedPhase = b.lastSentPacket
}

func (b *BandwidthSampler) RemoveObsoletePackets(now time.Time, leastUnacked congestion.PacketNumber) {
	b.connectionStateMap.RemoveUpTo(leastUnacked)
	if b.connectionStateMap.IsEmpty() || len(b.connectionStateMap.entries.ring) <= b.connectionStateMap.entries.minSize {
		return
	}
	if now.IsZero() {
		b.connectionStateMap.ShrinkIfUnderutilized(underutilizedShrinkOps)
		return
	}
	nowNs := b.toRelNs(now)
	if nowNs == invalidRelTimeNs {
		return
	}
	if b.connectionStateMap.entries.Len()*8 > len(b.connectionStateMap.entries.ring) {
		b.lastHighUtilNs = nowNs
		b.connectionStateMap.entries.lowUtilCount = 0
		return
	}
	if b.lastHighUtilNs == invalidRelTimeNs {
		b.lastHighUtilNs = nowNs
		return
	}
	if nowNs-b.lastHighUtilNs < idleShrinkCooldownNs {
		return
	}
	if b.connectionStateMap.ShrinkIfUnderutilized(1) {
		b.lastHighUtilNs = nowNs
	}
}

// RemoveAllObsoletePackets drains all tracked packets when no
// retransmittable bytes remain in flight, shrinking the underlying RingBuffer
// back to its initial capacity once it has been idle for idleShrinkCooldownNs
// (or immediately when now is zero).
func (b *BandwidthSampler) RemoveAllObsoletePackets(now time.Time) {
	if !b.connectionStateMap.IsEmpty() {
		b.connectionStateMap.RemoveUpTo(b.connectionStateMap.LastPacket() + 1)
	}
	if !b.connectionStateMap.IsEmpty() || len(b.connectionStateMap.entries.ring) <= b.connectionStateMap.entries.minSize {
		return
	}
	nowNs := b.toRelNs(now)
	if nowNs != invalidRelTimeNs && b.lastHighUtilNs != invalidRelTimeNs && nowNs-b.lastHighUtilNs < idleShrinkCooldownNs {
		return
	}
	if b.connectionStateMap.ShrinkIfEmpty() {
		b.lastHighUtilNs = invalidRelTimeNs
	}
}

// ConnectionStateMapStats returns the number of tracked packets and the
// current backing ring capacity (for diagnostics and tests).
func (b *BandwidthSampler) ConnectionStateMapStats() (present, capacity int) {
	return b.connectionStateMap.NumberOfPresentEntries(), len(b.connectionStateMap.entries.ring)
}

func (b *BandwidthSampler) TotalBytesSent() congestion.ByteCount {
	return b.totalBytesSent
}

func (b *BandwidthSampler) TotalBytesLost() congestion.ByteCount {
	return b.totalBytesLost
}

func (b *BandwidthSampler) TotalBytesAcked() congestion.ByteCount {
	return b.totalBytesAcked
}

func (b *BandwidthSampler) IsAppLimited() bool {
	return b.isAppLimited
}

func (b *BandwidthSampler) chooseA0Point(totalBytesAcked congestion.ByteCount, a0 *ackPoint) bool {
	if b.a0Candidates.Empty() {
		return false
	}

	if b.a0Candidates.Len() == 1 {
		*a0 = *b.a0Candidates.Front()
		return true
	}

	for i := 1; i < b.a0Candidates.Len(); i++ {
		if b.a0Candidates.Offset(i).totalBytesAcked > totalBytesAcked {
			*a0 = *b.a0Candidates.Offset(i - 1)
			if i > 1 {
				for j := 0; j < i-1; j++ {
					b.a0Candidates.PopFront()
				}
			}
			return true
		}
	}

	*a0 = *b.a0Candidates.Back()
	for b.a0Candidates.Len() > 1 {
		b.a0Candidates.PopFront()
	}
	return true
}

func (b *BandwidthSampler) onPacketAcknowledged(ackTime time.Time, packetNumber congestion.PacketNumber) bandwidthSample {
	sample := newBandwidthSample()
	b.lastAckedPacket = packetNumber
	sentPacketPointer := b.connectionStateMap.GetEntry(packetNumber)
	if sentPacketPointer == nil {
		return sample
	}

	ackTimeNs := b.toRelNs(ackTime)
	b.totalBytesAcked += sentPacketPointer.Size
	b.totalBytesSentAtLastAckedPacket = sentPacketPointer.SendTimeState.TotalBytesSent
	b.lastAckedPacketSentTimeNs = sentPacketPointer.SentTimeNs
	b.lastAckedPacketAckTimeNs = ackTimeNs
	b.lastAckedPacketAckTime = ackTime
	if b.overestimateAvoidance {
		b.recentAckPoints.Update(ackTimeNs, b.totalBytesAcked)
	}

	if b.isAppLimited {
		if b.endOfAppLimitedPhase == InvalidPacketNumber ||
			packetNumber > b.endOfAppLimitedPhase {
			b.isAppLimited = false
		}
	}

	if sentPacketPointer.lastAckedPacketSentTimeNs == invalidRelTimeNs {
		return sample
	}

	sendRate := InfBandwidth
	if sentPacketPointer.SentTimeNs > sentPacketPointer.lastAckedPacketSentTimeNs {
		sendRate = BandwidthFromDelta(
			sentPacketPointer.SendTimeState.TotalBytesSent-sentPacketPointer.totalBytesSentAtLastAckedPacket,
			time.Duration(sentPacketPointer.SentTimeNs-sentPacketPointer.lastAckedPacketSentTimeNs))
	}

	var a0 ackPoint
	if b.overestimateAvoidance && b.chooseA0Point(sentPacketPointer.SendTimeState.TotalBytesAcked, &a0) {
	} else {
		a0.ackTimeNs = sentPacketPointer.lastAckedPacketAckTimeNs
		a0.totalBytesAcked = sentPacketPointer.SendTimeState.TotalBytesAcked
	}

	ackDelta := time.Duration(ackTimeNs - a0.ackTimeNs)
	if a0.ackTimeNs == invalidRelTimeNs || ackDelta <= 0 {
		return sample
	}

	ackRate := BandwidthFromDelta(b.totalBytesAcked-a0.totalBytesAcked, ackDelta)

	sample.bandwidth = min(sendRate, ackRate)
	sample.rtt = time.Duration(ackTimeNs - sentPacketPointer.SentTimeNs)
	sample.sendRate = sendRate
	sentPacketToSendTimeState(sentPacketPointer, &sample.stateAtSend)

	return sample
}

func (b *BandwidthSampler) onAckEventEnd(
	bandwidthEstimate Bandwidth,
	isNewMaxBandwidth bool,
	roundTripCount RoundTripCount,
) congestion.ByteCount {
	if b.maxAckHeightTracker == nil {
		b.totalBytesAckedAfterLastAckEvent = b.totalBytesAcked
		return 0
	}
	newlyAckedBytes := b.totalBytesAcked - b.totalBytesAckedAfterLastAckEvent
	if newlyAckedBytes == 0 {
		return 0
	}
	b.totalBytesAckedAfterLastAckEvent = b.totalBytesAcked
	extraAcked := b.maxAckHeightTracker.Update(
		bandwidthEstimate,
		isNewMaxBandwidth,
		roundTripCount,
		b.lastSentPacket,
		b.lastAckedPacket,
		b.lastAckedPacketAckTime,
		newlyAckedBytes)
	if b.overestimateAvoidance && extraAcked == 0 {
		b.a0Candidates.PushBack(*b.recentAckPoints.LessRecentPoint())
	}
	return extraAcked
}

func sentPacketToSendTimeState(sentPacket *ConnectionStateOnSentPacket, sendTimeState *SendTimeState) {
	*sendTimeState = sentPacket.SendTimeState
	sendTimeState.IsValid = true
	sendTimeState.Size = sentPacket.Size
}
