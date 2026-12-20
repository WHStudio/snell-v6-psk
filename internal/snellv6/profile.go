// SPDX-License-Identifier: GPL-3.0-or-later

package snellv6

import (
	"encoding/binary"
	"fmt"
	"math/bits"

	"golang.org/x/crypto/blake2b"
)

// Constants and derivation order strictly match MetaCubeX/mihomo
// (transport/snell/v6_profile.go & v6.go), which follow the protocol notes
// published by SagerNet/sing-snell (GPL-3.0-or-later).
const (
	SaltSize         = 16
	TagSize          = 16
	HeaderPlainSize  = 7
	HeaderCipherSize = HeaderPlainSize + TagSize // 23
	MinPSKLength     = 12
	MaxPSKLength     = 255
	DefaultPSKLength = 48

	v6GoldenGamma uint64 = 0x9e3779b97f4a7c15

	v6LabelPadding       uint32 = 0
	v6LabelBitPercent    uint32 = 1
	v6LabelMotif         uint32 = 2
	v6LabelMixOffset     uint32 = 3
	v6LabelSalt          uint32 = 3
	v6LabelProfileID     uint32 = 5
	v6LabelGenerator     uint32 = 6
	v6LabelPadMin        uint32 = 7
	v6LabelPadMax        uint32 = 8
	v6LabelPadCount      uint32 = 9
	v6LabelPadInterval   uint32 = 10
	v6LabelSmallLimit    uint32 = 11
	v6LabelBitMin        uint32 = 12
	v6LabelBitMax        uint32 = 13
	v6LabelPrefixMin     uint32 = 14
	v6LabelPrefixMax     uint32 = 15
	v6LabelMixMode       uint32 = 16
	v6LabelMixRounds     uint32 = 17
	v6LabelMixStride     uint32 = 18
	v6LabelMixOffsetBase uint32 = 19
	v6LabelMixBlock      uint32 = 20
	v6LabelChunkPolicy   uint32 = 21
	v6LabelChunkInitial  uint32 = 22
	v6LabelChunkFirstCap uint32 = 22
	v6LabelChunkMax      uint32 = 23
	v6LabelChunkStep     uint32 = 24
	v6LabelChunkJitter   uint32 = 25
	v6LabelChunkBucket   uint32 = 26
	v6LabelIdleReset     uint32 = 27
	v6LabelWritePolicy   uint32 = 28
	v6LabelWriteFirst    uint32 = 29
	v6LabelWriteBucket   uint32 = 30
	v6LabelWriteSeq      uint32 = 31
	v6LabelWriteJitter   uint32 = 32
	v6LabelRecordPrefix  uint32 = 33
	v6LabelPayloadPad    uint32 = 34
	v6LabelWriteTarget   uint32 = 35
	v6LabelWriteJitterV  uint32 = 36
	v6LabelWriteNext     uint32 = 37
	v6LabelChunkSize     uint32 = 38
	v6LabelChunkJitterV  uint32 = 39

	v6HandshakeDomain    uint32 = 0x7053
	v6MixHandshakeDomain uint32 = 0x51a7
	v6ChunkInitialDomain uint32 = 0xf17c

	v6NSSeedProfile uint64 = 0xb46c2e7d9a1538f1
	v6NSSeedPrefix  uint64 = 0x5d9217c083e64ab9
	v6NSSeedMotif   uint64 = 0xa71f0c54d8396e2b
	v6NSSeedSalt    uint64 = 0x3e8a91b52740f6cd
	v6NSSeedMix     uint64 = 0xc9f4260b7d1e835a
	v6NSSeedChunk   uint64 = 0x62d0b5e19c4a783f
	v6NSSeedWrite   uint64 = 0x917b3c48e6a205d4

	v6DomainMul    uint64 = 0xd6e8feb86659fd93
	v6NamespaceAdd uint64 = 0xa0761d6478bd642f
	v6CoefB        uint64 = 0x589965cc75374cc3
	v6AddB         uint64 = 0x33a213ec50ffe2e9
	v6CoefA        uint64 = 0xe7037ed1a0b428db
	v6AddA         uint64 = 0x8f3907f7b2b80c35

	v6SaltNSXor       uint64 = 0xdaa66d2c7ddf743f
	v6MaxExtraPadding int    = 0x02da // 730
)

var v6ProfileSeed = [24]byte{
	0x8d, 0x41, 0xa7, 0x13, 0x5c, 0xe2, 0x09, 0xbb, 0x70, 0x2f, 0xd6, 0x94,
	0x33, 0x18, 0xc0, 0x6e, 0x4a, 0x91, 0x25, 0xfd, 0xb8, 0x03, 0x77, 0xac,
}

var v6BitRotateTable = [128]byte{
	0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80,
	0x03, 0x05, 0x09, 0x11, 0x21, 0x41, 0x81, 0x06, 0x0a, 0x12, 0x22, 0x42, 0x82, 0x0c, 0x18, 0x24,
	0x07, 0x0b, 0x13, 0x23, 0x43, 0x83, 0x0d, 0x19, 0x31, 0x61, 0xc1, 0x0e, 0x1c, 0x38, 0x70, 0xe0,
	0x0f, 0x17, 0x27, 0x47, 0x87, 0x1b, 0x33, 0x63, 0xc3, 0x1d, 0x39, 0x71, 0xe1, 0x3c, 0x78, 0xf0,
	0xf8, 0xf4, 0xec, 0xdc, 0xbc, 0x7c, 0xf2, 0xe6, 0xce, 0x9e, 0x3e, 0xf1, 0xe3, 0xc7, 0x8f, 0x1f,
	0xfc, 0xfa, 0xf6, 0xee, 0xde, 0xbe, 0x7e, 0xf9, 0xf5, 0xed, 0xdd, 0xbd, 0x7d, 0xf3, 0xe7, 0xdb,
	0xfe, 0xfd, 0xfb, 0xf7, 0xef, 0xdf, 0xbf, 0x7f, 0xfe, 0xfd, 0xfb, 0xf7, 0xef, 0xdf, 0xbf, 0x7f,
}

// ValidatePSK checks that psk falls within the Snell v6 protocol bounds (12..255 bytes).
func ValidatePSK(psk []byte) error {
	if len(psk) < MinPSKLength || len(psk) > MaxPSKLength {
		return fmt.Errorf("snell v6 psk length must be between %d and %d bytes (got %d)", MinPSKLength, MaxPSKLength, len(psk))
	}
	return nil
}

func v6SplitMix64(x uint64) uint64 {
	x ^= x >> 30
	x *= 0xbf58476d1ce4e5b9
	x ^= x >> 27
	x *= 0x94d049bb133111eb
	x ^= x >> 31
	return x
}

func v6PRF32Fold(namespace uint64, label uint32, a uint64, b uint64) uint32 {
	x := namespace ^ (b*v6CoefB + v6AddB) ^ (uint64(label) * v6GoldenGamma) ^ (a*v6CoefA + v6AddA)
	y := v6SplitMix64(x)
	return uint32(y ^ (y >> 32))
}

func v6Pick(raw uint32, lo, hi int) int {
	return lo + int(uint64(raw)%uint64(hi-lo+1))
}

func v6PickU32(raw uint32, lo, hi uint32) uint32 {
	return lo + raw%(hi-lo+1)
}

// Namespaces holds the 7 domain-separated 64-bit PRF namespaces derived from the PSK.
type Namespaces struct {
	Profile uint64 `json:"profile"`
	Prefix  uint64 `json:"prefix"`
	Motif   uint64 `json:"motif"`
	Salt    uint64 `json:"salt"`
	Mix     uint64 `json:"mix"`
	Chunk   uint64 `json:"chunk"`
	Write   uint64 `json:"write"`
}

func v6DeriveNamespace(secret []byte, label uint32, seedConst uint64) uint64 {
	s0 := binary.LittleEndian.Uint64(secret[0:])
	s1 := binary.LittleEndian.Uint64(secret[8:])
	s2 := binary.LittleEndian.Uint64(secret[16:])
	s3 := binary.LittleEndian.Uint64(secret[24:])
	mixed := uint64(label)*v6DomainMul ^
		(seedConst + v6NamespaceAdd) ^
		s0 ^
		(s1 + v6GoldenGamma) ^
		bits.RotateLeft64(s2, 17) ^
		bits.RotateLeft64(s3, -11)
	return v6SplitMix64(mixed)
}

func newNamespaces(secret []byte) Namespaces {
	return Namespaces{
		Profile: v6DeriveNamespace(secret, v6LabelProfileID, v6NSSeedProfile),
		Prefix:  v6DeriveNamespace(secret, v6LabelPadding, v6NSSeedPrefix),
		Motif:   v6DeriveNamespace(secret, v6LabelMotif, v6NSSeedMotif),
		Salt:    v6DeriveNamespace(secret, v6LabelSalt, v6NSSeedSalt),
		Mix:     v6DeriveNamespace(secret, v6LabelMixMode, v6NSSeedMix),
		Chunk:   v6DeriveNamespace(secret, v6LabelChunkPolicy, v6NSSeedChunk),
		Write:   v6DeriveNamespace(secret, v6LabelWritePolicy, v6NSSeedWrite),
	}
}

func (n Namespaces) forLabel(label uint32) uint64 {
	switch label {
	case v6LabelPadding, v6LabelBitPercent, v6LabelPrefixMin, v6LabelPrefixMax, v6LabelRecordPrefix, v6LabelPayloadPad:
		return n.Prefix
	case v6LabelMotif:
		return n.Motif
	case v6LabelMixOffset, v6LabelMixMode, v6LabelMixRounds, v6LabelMixStride, v6LabelMixOffsetBase, v6LabelMixBlock:
		return n.Mix
	case v6LabelChunkPolicy, v6LabelChunkInitial, v6LabelChunkMax, v6LabelChunkStep, v6LabelChunkJitter, v6LabelChunkBucket, v6LabelChunkSize, v6LabelChunkJitterV:
		return n.Chunk
	case v6LabelWritePolicy, v6LabelWriteFirst, v6LabelWriteBucket, v6LabelWriteSeq, v6LabelWriteJitter, v6LabelWriteTarget, v6LabelWriteJitterV, v6LabelWriteNext:
		return n.Write
	default:
		return n.Profile
	}
}

func (n Namespaces) prf32(label, a, b uint32) uint32 {
	return v6PRF32Fold(n.forLabel(label), label, uint64(a), uint64(b))
}

func (n Namespaces) prfStatic(label, domain uint32) uint32 {
	return v6PRF32Fold(n.forLabel(label), label, 0, uint64(domain))
}

func (n Namespaces) prfBytes(label, a uint32, output []byte) {
	seed := n.forLabel(label) ^
		(uint64(a)*v6DomainMul + 0xb57de1f3f82cb33f) ^
		(uint64(label) * 0xa24baed4963ee407) ^
		(uint64(len(output))*0x165667b19e3779f9 + 0x0d4cd3e7b14a36d7)
	offset := 0
	for offset < len(output) {
		seed += v6GoldenGamma
		block := v6SplitMix64(seed)
		for shift := 0; shift < 64 && offset < len(output); shift += 8 {
			output[offset] = byte(block >> shift)
			offset++
		}
	}
}

// Profile represents the complete deterministic Snell v6 traffic-shaping profile derived from a PSK.
type Profile struct {
	Namespaces Namespaces `json:"namespaces"`

	Generator          uint32 `json:"generator"`
	PadMin             int    `json:"pad_min"`
	PadMax             int    `json:"pad_max"`
	PadCount           uint32 `json:"pad_count"`
	PadInterval        uint32 `json:"pad_interval"`
	SmallLimit         int    `json:"small_limit"`
	BitMin             uint32 `json:"bit_min"`
	BitMax             uint32 `json:"bit_max"`
	PrefixMinRecord    int    `json:"prefix_min_record"`
	PrefixMaxRecord    int    `json:"prefix_max_record"`
	MixMode            uint32 `json:"mix_mode"`
	MixRounds          uint32 `json:"mix_rounds"`
	MixStride          int    `json:"mix_stride"`
	MixOffsetBase      int    `json:"mix_offset_base"`
	MixBlock           int    `json:"mix_block"`
	ChunkPolicy        uint32 `json:"chunk_policy"`
	ChunkInitial       int    `json:"chunk_initial"`
	FirstRecordCap     int    `json:"first_record_cap"`
	ChunkMax           int    `json:"chunk_max"`
	ChunkStep          int    `json:"chunk_step"`
	ChunkJitter        int    `json:"chunk_jitter"`
	IdleResetSec       int    `json:"idle_reset_sec"`
	WritePolicy        uint32 `json:"write_policy"`
	WriteFirst         uint32 `json:"write_first"`
	ChunkBuckets       [8]int `json:"chunk_buckets"`
	WriteBuckets       [8]int `json:"write_buckets"`
	WriteSeq           [8]int `json:"write_seq"`
	WriteJitter        int    `json:"write_jitter"`
	WriteJitterPct     int    `json:"write_jitter_pct"`
	G1                 int    `json:"g1"`
	G2                 int    `json:"g2"`
	G3                 int    `json:"g3"`
	G4                 int    `json:"g4"`
	G5                 int    `json:"g5"`
	G6                 int    `json:"g6"`
	SaltBlockLen       int    `json:"salt_block_len"`
	MixStrideHandshake int    `json:"mix_stride_handshake"`
	MixRoundsHandshake uint32 `json:"mix_rounds_handshake"`
}

func profileSecret(psk []byte) [32]byte {
	var stackBuf [24 + MaxPSKLength]byte
	if len(psk) <= MaxPSKLength {
		copy(stackBuf[:24], v6ProfileSeed[:])
		copy(stackBuf[24:], psk)
		return blake2b.Sum256(stackBuf[:24+len(psk)])
	}
	input := make([]byte, len(v6ProfileSeed)+len(psk))
	copy(input, v6ProfileSeed[:])
	copy(input[len(v6ProfileSeed):], psk)
	return blake2b.Sum256(input)
}

// DeriveProfile derives the complete Snell v6 profile from psk.
func DeriveProfile(psk []byte) *Profile {
	secret := profileSecret(psk)
	ns := newNamespaces(secret[:])

	padMin := v6Pick(ns.prfStatic(v6LabelPadMin, 0), 0x18, 0xa0)
	padMax := min(padMin+v6Pick(ns.prfStatic(v6LabelPadMax, 0), 0xa0, 0x3c0), v6MaxExtraPadding)

	prefixMinHS := v6Pick(ns.prfStatic(v6LabelPrefixMin, v6HandshakeDomain), 0x10, 0x60)
	prefixMaxHS := min(prefixMinHS+v6Pick(ns.prfStatic(v6LabelPrefixMax, v6HandshakeDomain), 0x10, 0xa0), 0x80)
	prefixMinHS = min(prefixMinHS, prefixMaxHS)
	saltPrefixLen := v6Pick(ns.prfStatic(v6LabelRecordPrefix, v6HandshakeDomain), prefixMinHS, prefixMaxHS)
	saltBlockLen := SaltSize + saltPrefixLen

	mixRoundsHS := v6PickU32(ns.prfStatic(v6LabelMixRounds, v6MixHandshakeDomain), 1, 4)
	mixStrideHS := v6Pick(ns.prfStatic(v6LabelMixStride, v6MixHandshakeDomain), 0x11, 0xfb)

	prefixMinRecord := v6Pick(ns.prfStatic(v6LabelPrefixMin, 0), 0x08, 0x50)
	prefixMaxRecord := min(prefixMinRecord+v6Pick(ns.prfStatic(v6LabelPrefixMax, 0), 0x10, 0xa0), 0x80)
	prefixMinRecord = min(prefixMinRecord, prefixMaxRecord)

	chunkInitial := max(0x60, min(v6Pick(ns.prfStatic(v6LabelChunkInitial, 0), 0x200, 0x05b4), 0x05b4))
	firstRecordCap := max(0x100, min(v6Pick(ns.prfStatic(v6LabelChunkFirstCap, v6ChunkInitialDomain), 0x100, 0x300), min(chunkInitial, 0x300)))
	chunkMax := max(v6Pick(ns.prfStatic(v6LabelChunkMax, 0), 0x2000, 0x3fff), chunkInitial)

	p := &Profile{
		Namespaces:         ns,
		Generator:          ns.prfStatic(v6LabelGenerator, 0) & 3,
		PadMin:             padMin,
		PadMax:             padMax,
		PadCount:           v6PickU32(ns.prfStatic(v6LabelPadCount, 0), 2, 8),
		PadInterval:        v6PickU32(ns.prfStatic(v6LabelPadInterval, 0), 2, 0x0b),
		SmallLimit:         v6Pick(ns.prfStatic(v6LabelSmallLimit, 0), 0x60, 0x300),
		BitMin:             v6PickU32(ns.prfStatic(v6LabelBitMin, 0), 0x18, 0x29),
		BitMax:             v6PickU32(ns.prfStatic(v6LabelBitMax, 0), 0x3a, 0x4c),
		PrefixMinRecord:    prefixMinRecord,
		PrefixMaxRecord:    prefixMaxRecord,
		MixMode:            ns.prfStatic(v6LabelMixMode, 0) % 3,
		MixRounds:          v6PickU32(ns.prfStatic(v6LabelMixRounds, 0), 1, 3),
		MixStride:          v6Pick(ns.prfStatic(v6LabelMixStride, 0), 2, 13),
		MixOffsetBase:      v6Pick(ns.prfStatic(v6LabelMixOffsetBase, 0), 0, 15),
		MixBlock:           v6Pick(ns.prfStatic(v6LabelMixBlock, 0), 8, 0x40),
		ChunkPolicy:        ns.prfStatic(v6LabelChunkPolicy, 0) % 3,
		ChunkInitial:       chunkInitial,
		FirstRecordCap:     firstRecordCap,
		ChunkMax:           chunkMax,
		ChunkStep:          min(v6Pick(ns.prfStatic(v6LabelChunkStep, 0), 0x400, 0x1000), 0x0b68),
		ChunkJitter:        min(v6Pick(ns.prfStatic(v6LabelChunkJitter, 0), 0x10, 0xc0), 0x0b6),
		IdleResetSec:       v6Pick(ns.prfStatic(v6LabelIdleReset, 0), 0x0c, 0x5a),
		WritePolicy:        ns.prfStatic(v6LabelWritePolicy, 0) % 3,
		WriteFirst:         v6PickU32(ns.prfStatic(v6LabelWriteFirst, 0), 4, 8),
		WriteJitter:        v6Pick(ns.prfStatic(v6LabelWriteJitter, 0), 0x08, 0x60),
		WriteJitterPct:     v6Pick(ns.prfStatic(v6LabelWritePolicy, 0x504c), 8, 0x30),
		G1:                 v6Pick(ns.prfStatic(v6LabelGenerator, 1), 0x18, 0x80),
		G2:                 v6Pick(ns.prfStatic(v6LabelGenerator, 2), 0x10, 0x60),
		G3:                 v6Pick(ns.prfStatic(v6LabelGenerator, 3), 0x10, 0x60),
		G4:                 v6Pick(ns.prfStatic(v6LabelGenerator, 4), 0x00, 0x09),
		G5:                 v6Pick(ns.prfStatic(v6LabelGenerator, 5), 0x01, 0x08),
		G6:                 v6Pick(ns.prfStatic(v6LabelGenerator, 6), 0x07, 0x17),
		SaltBlockLen:       saltBlockLen,
		MixStrideHandshake: mixStrideHS,
		MixRoundsHandshake: mixRoundsHS,
	}

	for index := 0; index < 8; index++ {
		p.ChunkBuckets[index] = v6Pick(ns.prfStatic(v6LabelChunkBucket, uint32(index)), 0x1000, chunkMax)
		p.WriteBuckets[index] = v6Pick(ns.prfStatic(v6LabelWriteBucket, uint32(index)), 0x140, 0x05b4)
		p.WriteSeq[index] = v6Pick(ns.prfStatic(v6LabelWriteSeq, uint32(index)), 0x168, 0x05b4)
	}

	return p
}

// RecordPrefixLen returns the unencrypted prefix length for record seq.
func (p *Profile) RecordPrefixLen(seq uint32) int {
	return v6Pick(p.Namespaces.prf32(v6LabelRecordPrefix, seq, 0), p.PrefixMinRecord, p.PrefixMaxRecord)
}

// PaddingLen returns the padding length for record seq.
func (p *Profile) PaddingLen(seq uint32, payloadLen, prefixLen, saltPrefixLen, totalLen int) int {
	paddingLen := 0
	if seq < p.PadCount || (payloadLen > 0 && payloadLen <= p.SmallLimit) || (p.PadInterval > 0 && seq%p.PadInterval == 0) {
		paddingLen = v6Pick(p.Namespaces.prf32(v6LabelPayloadPad, seq, uint32(payloadLen)), p.PadMin, p.PadMax)
	}
	payloadTagLen := 0
	if payloadLen > 0 {
		payloadTagLen = TagSize
	}
	frameLen := totalLen + prefixLen + HeaderCipherSize + paddingLen + payloadLen + payloadTagLen
	targetLen := p.writeTarget(seq, frameLen)
	if targetLen > frameLen {
		paddingLen += min(targetLen-frameLen, v6MaxExtraPadding)
	}
	if totalLen > 0 {
		paddingLen = p.firstRecordPaddingLen(paddingLen, prefixLen, saltPrefixLen, payloadLen)
	}
	return min(paddingLen, 0xffff)
}

func (p *Profile) writeTarget(seq uint32, frameLen int) int {
	if frameLen > 0x05b3 {
		if frameLen <= 0xffff {
			return frameLen
		}
		return 0xffff
	}
	var targetLen int
	if seq < p.WriteFirst {
		targetLen = p.WriteSeq[seq]
	} else {
		targetLen = p.WriteBuckets[p.Namespaces.prf32(v6LabelWriteTarget, seq, uint32(frameLen))%uint32(len(p.WriteBuckets))]
	}
	if p.WritePolicy == 2 {
		rawJitter := p.Namespaces.prf32(v6LabelWriteJitterV, seq, 0)
		jitter := int(rawJitter%uint32(p.WriteJitter*2+1)) - p.WriteJitter
		targetLen = max(targetLen+jitter, 1)
	}
	spread := min(v6MaxExtraPadding, int(uint64(frameLen)*uint64(p.WriteJitterPct)/100))
	if p.Namespaces.prf32(v6LabelWriteTarget, seq, uint32(spread))&1 == 0 {
		if targetLen+spread <= 0xffff {
			targetLen += spread
		} else {
			targetLen = 0xffff
		}
	} else {
		halfSpread := spread >> 1
		if targetLen > halfSpread {
			targetLen -= halfSpread
		}
	}
	for targetLen >= 0 && frameLen > targetLen {
		nextLen := p.WriteBuckets[p.Namespaces.prf32(v6LabelWriteNext, seq, uint32(targetLen))%uint32(len(p.WriteBuckets))]
		if nextLen <= targetLen {
			nextLen = targetLen + p.PadMax
			if nextLen > 0xffff {
				return 0xffff
			}
		}
		targetLen = nextLen
	}
	return targetLen
}

func (p *Profile) firstRecordPaddingLen(paddingLen, prefixLen, saltPrefixLen, payloadLen int) int {
	overheadLen := saltPrefixLen + prefixLen + paddingLen
	thresholdInput := payloadLen + 0x37
	if payloadLen == 0 {
		thresholdInput = payloadLen + 0x27
	}
	threshold := max((thresholdInput*25+0x4a)/75, 0xc0)
	if overheadLen >= threshold {
		return paddingLen
	}
	targetPaddingLen := threshold - saltPrefixLen - prefixLen
	maxPaddingLen := p.PadMax + v6MaxExtraPadding
	if maxPaddingLen <= targetPaddingLen {
		targetPaddingLen = maxPaddingLen
	}
	if targetPaddingLen > 0xfffe {
		return paddingLen
	}
	return targetPaddingLen
}

// FillPadding fills output with deterministic shaped padding bytes for seq.
func (p *Profile) FillPadding(seq uint32, output []byte) {
	if len(output) == 0 {
		return
	}
	p.Namespaces.prfBytes(v6LabelPadding, seq, output)
	switch p.Generator {
	case 0:
		bitCount := v6PickU32(p.Namespaces.prf32(v6LabelBitPercent, seq, 0), p.BitMin, p.BitMax)
		rotate := 1
		scaled := int(bitCount) * 8
		if scaled > 0x31 {
			rotate = 7
			if scaled <= 0x02ed {
				rotate = (scaled + 0x32) / 100
			}
		}
		tableRow := max(rotate, 1) * 16
		for index, value := range output {
			raw := byte(int(value) + index)
			tableValue := v6BitRotateTable[tableRow+int((raw^value)&0x0f)]
			output[index] = bits.RotateLeft8(tableValue, int((raw^(value>>4))&7))
		}
	case 1:
		totalG := p.G1 + p.G2 + p.G3
		g12 := p.G1 + p.G2
		for index, value := range output {
			bucket := int(value) % totalG
			switch {
			case bucket < p.G1:
				output[index] = byte(v6Pick(uint32(byte(int(value)+index)), 0x20, 0x7e))
			case bucket < g12:
				output[index] = byte(v6Pick(uint32(byte(int(value)^index)), 0x80, 0xbf))
			default:
				output[index] = byte(v6Pick(uint32(byte(int(value)+index*7)), 0xc0, 0xff))
			}
		}
	case 2:
		for index, value := range output {
			low := (int(value&0x0f) + p.G4 + (index & 1)) % 10
			high := (int(value) + ((index & 3) << 4) + 0x30) & 0xf0
			output[index] = byte(high | low)
		}
	case 3:
		var motif [32]byte
		p.Namespaces.prfBytes(v6LabelMotif, seq, motif[:])
		motifLen := p.G5 * 4
		if motifLen == 0 {
			motifLen = 4
		}
		period := max(p.G6, 5)
		blockOffset := 0
		motifOffset := 0
		for index, value := range output {
			switch {
			case blockOffset < period-3:
				output[index] = byte((p.G5+3)*index) ^ motif[motifOffset%len(motif)]
			case blockOffset < period-1:
				output[index] = byte(0x30 | (int(value) % 10))
			}
			blockOffset++
			if blockOffset == period {
				blockOffset = 0
			}
			motifOffset++
			if motifOffset == motifLen {
				motifOffset = 0
			}
		}
	}
}

func v6SaltShufflePRF(nsSalt uint64, domain, index uint32) uint32 {
	rdx := uint64(index)*v6CoefB + v6AddB
	rdi := nsSalt ^ v6SaltNSXor
	rsi := uint64(domain)*v6CoefA + v6AddA
	y := v6SplitMix64((rdx ^ rdi) ^ rsi)
	return uint32(y ^ (y >> 32))
}

func v6ShufflePerm(nsSalt uint64, rounds uint8, length int) []byte {
	out := make([]byte, length)
	for index := range out {
		out[index] = byte(index)
	}
	if length == 0 {
		return out
	}
	if rounds == 0 {
		rounds = 1
	}
	for round := uint32(0); round < uint32(rounds); round++ {
		domain := v6MixHandshakeDomain + round
		for i := 0; i < length; i++ {
			span := uint64(length - i)
			raw := uint64(v6SaltShufflePRF(nsSalt, domain, uint32(i)))
			j := i + int(raw%span)
			out[i], out[j] = out[j], out[i]
		}
	}
	return out
}

func v6SaltMask(nsSalt uint64, mixStride uint8, index uint32) byte {
	prf := v6PRF32Fold(nsSalt, v6LabelMotif, uint64(v6MixHandshakeDomain), uint64(index))
	return byte(index)*mixStride ^ byte(prf)
}

// WriteSaltBlock scatters salt into block (which must already hold FillPadding(0xffffffff)).
func (p *Profile) WriteSaltBlock(salt, block []byte) {
	perm := v6ShufflePerm(p.Namespaces.Salt, byte(p.MixRoundsHandshake), len(block))
	for i := 0; i < SaltSize; i++ {
		block[perm[i]] = v6SaltMask(p.Namespaces.Salt, byte(p.MixStrideHandshake), uint32(i)) ^ salt[i]
	}
}

// ExtractSalt recovers the 16-byte salt from a received salt block.
func (p *Profile) ExtractSalt(block []byte) [SaltSize]byte {
	perm := v6ShufflePerm(p.Namespaces.Salt, byte(p.MixRoundsHandshake), len(block))
	var out [SaltSize]byte
	for i := 0; i < SaltSize; i++ {
		out[i] = v6SaltMask(p.Namespaces.Salt, byte(p.MixStrideHandshake), uint32(i)) ^ block[perm[i]]
	}
	return out
}

// MixPaddingPayload performs the self-inverse byte/block interleave between padding and ciphertext.
func (p *Profile) MixPaddingPayload(seq uint32, padding, payloadCipher []byte) {
	n := min(len(padding), len(payloadCipher))
	if n == 0 {
		return
	}
	for round := uint32(0); round < p.MixRounds; round++ {
		switch p.MixMode {
		case 0:
			stride := max(p.MixStride+int(round%3), 1)
			if stride == 1 {
				for i := 0; i < n; i++ {
					padding[i], payloadCipher[i] = payloadCipher[i], padding[i]
				}
				continue
			}
			for off := p.MixOffsetBase % stride; off < n; off += stride {
				padding[off], payloadCipher[off] = payloadCipher[off], padding[off]
			}
		case 1:
			blk := p.MixBlock
			for off := int(round&1) * blk; off+blk <= n; off += blk * 2 {
				for i := off; i < off+blk; i++ {
					padding[i], payloadCipher[i] = payloadCipher[i], padding[i]
				}
			}
		case 2:
			stride := max(p.MixStride+int(round%3), 1)
			off := int((uint64(p.Namespaces.prf32(v6LabelMixOffset, seq, round)) + uint64(p.MixOffsetBase)) % uint64(stride))
			if stride == 1 {
				for i := 0; i < n; i++ {
					padding[i], payloadCipher[i] = payloadCipher[i], padding[i]
				}
				continue
			}
			for ; off < n; off += stride {
				padding[off], payloadCipher[off] = payloadCipher[off], padding[off]
			}
		}
	}
}
