// SPDX-License-Identifier: GPL-3.0-or-later

package snellv6

import (
	"encoding/binary"
	"fmt"
	"math"
	"math/bits"

	"golang.org/x/crypto/blake2b"
)

// Rules defines the 27 strict hard-gate thresholds for high-quality Snell v6 profiles.
type Rules struct {
	Generator            uint32  `json:"generator"`
	G1RatioMin           float64 `json:"g1_ratio_min"`
	G1Min                int     `json:"g1_min"`
	MixMode              uint32  `json:"mix_mode"`
	MixRoundsMin         uint32  `json:"mix_rounds_min"`
	MixStrideMin         int     `json:"mix_stride_min"`
	MixStrideMax         int     `json:"mix_stride_max"`
	ChunkPolicy          uint32  `json:"chunk_policy"`
	ChunkMaxMin          int     `json:"chunk_max_min"`
	ChunkInitialMin      int     `json:"chunk_initial_min"`
	FirstRecordCapMin    int     `json:"first_record_cap_min"`
	ChunkStepMin         int     `json:"chunk_step_min"`
	ChunkJitterMin       int     `json:"chunk_jitter_min"`
	IdleResetMin         int     `json:"idle_reset_min"`
	IdleResetMax         int     `json:"idle_reset_max"`
	WritePolicy          uint32  `json:"write_policy"`
	WriteJitterMin       int     `json:"write_jitter_min"`
	WriteJitterMax       int     `json:"write_jitter_max"`
	WriteJitterPctMax    int     `json:"write_jitter_pct_max"`
	WriteFirstMin        uint32  `json:"write_first_min"`
	WriteSeq0Min         int     `json:"write_seq0_min"`
	WriteSeq0Max         int     `json:"write_seq0_max"`
	PadMinMax            int     `json:"pad_min_max"`
	PadMaxMax            int     `json:"pad_max_max"`
	PadCountMin          uint32  `json:"pad_count_min"`
	PadIntervalMin       uint32  `json:"pad_interval_min"`
	SmallLimitMin        int     `json:"small_limit_min"`
	SmallLimitMax        int     `json:"small_limit_max"`
	SaltBlockMin         int     `json:"salt_block_min"`
	SaltBlockMax         int     `json:"salt_block_max"`
	MixRoundsHSMin       uint32  `json:"mix_rounds_hs_min"`
	PrefixMinMax         int     `json:"prefix_min_max"`
	PrefixMaxMax         int     `json:"prefix_max_max"`
	FirstPktLenMax       int     `json:"first_pkt_len_max"`
	FirstPktPrintableMin float64 `json:"first_pkt_printable_min"`
}

// DefaultRules returns the recommended 27-constraint anti-censorship + high-performance rule set.
func DefaultRules() Rules {
	return Rules{
		Generator:            1,
		G1RatioMin:           0.58,
		G1Min:                92,
		MixMode:              2,
		MixRoundsMin:         2,
		MixStrideMin:         2,
		MixStrideMax:         7,
		ChunkPolicy:          2,
		ChunkMaxMin:          12288,
		ChunkInitialMin:      800,
		FirstRecordCapMin:    352,
		ChunkStepMin:         1500,
		ChunkJitterMin:       40,
		IdleResetMin:         25,
		IdleResetMax:         80,
		WritePolicy:          2,
		WriteJitterMin:       16,
		WriteJitterMax:       88,
		WriteJitterPctMax:    36,
		WriteFirstMin:        4,
		WriteSeq0Min:         450,
		WriteSeq0Max:         1150,
		PadMinMax:            104,
		PadMaxMax:            540,
		PadCountMin:          3,
		PadIntervalMin:       5,
		SmallLimitMin:        144,
		SmallLimitMax:        512,
		SaltBlockMin:         44,
		SaltBlockMax:         104,
		MixRoundsHSMin:       2,
		PrefixMinMax:         40,
		PrefixMaxMax:         96,
		FirstPktLenMax:       1380,
		FirstPktPrintableMin: 0.52,
	}
}

// Metrics holds simulated first-packet wire statistics and steady-state overhead estimates.
type Metrics struct {
	FirstPktLen        int     `json:"first_pkt_len"`
	SaltBlockLen       int     `json:"salt_block_len"`
	SaltPrefixLen      int     `json:"salt_prefix_len"`
	Prefix0Len         int     `json:"prefix0_len"`
	Padding0Len        int     `json:"padding0_len"`
	StaticExposedBytes int     `json:"static_exposed_bytes"`
	ShapingRatio       float64 `json:"shaping_ratio"`
	PrintableRatio     float64 `json:"printable_ratio"`
	AvgPopcount        float64 `json:"avg_popcount"`
	ShannonEntropy     float64 `json:"shannon_entropy"`
	AvgMaxASCIIRun     float64 `json:"avg_max_ascii_run"`
	First6PrintablePr  float64 `json:"first6_printable_prob"`
	SteadyOverheadPct  float64 `json:"steady_overhead_pct"`
	G1Ratio            float64 `json:"g1_ratio"`
}

// Evaluation is the full audit result for a single PSK.
type Evaluation struct {
	PSK     string   `json:"psk"`
	Length  int      `json:"length"`
	Passed  bool     `json:"passed"`
	Score   float64  `json:"score"`
	Fails   []string `json:"fails,omitempty"`
	Metrics Metrics  `json:"metrics"`
	Profile *Profile `json:"profile"`
}

func shannonEntropy(data []byte) float64 {
	if len(data) == 0 {
		return 0
	}
	var counts [256]int
	for _, b := range data {
		counts[b]++
	}
	n := float64(len(data))
	ent := 0.0
	for _, c := range counts {
		if c > 0 {
			p := float64(c) / n
			ent -= p * math.Log2(p)
		}
	}
	return ent
}

func maxPrintableRun(data []byte) int {
	best, cur := 0, 0
	for _, b := range data {
		if b >= 0x20 && b <= 0x7e {
			cur++
			if cur > best {
				best = cur
			}
		} else {
			cur = 0
		}
	}
	return best
}

// SimulateFirstPacket builds a wire-level seq=0 packet (default 24B CONNECT header) and averages
// statistical metrics across trials deterministic simulated salts/ciphertexts.
func SimulateFirstPacket(p *Profile, payloadLen, trials int) Metrics {
	if trials < 1 {
		trials = 1
	}
	saltBlockLen := p.SaltBlockLen
	saltPrefixLen := saltBlockLen - SaltSize
	prefixLen := p.RecordPrefixLen(0)
	padLen := p.PaddingLen(0, payloadLen, prefixLen, saltPrefixLen, saltBlockLen)
	payloadCipherLen := 0
	if payloadLen > 0 {
		payloadCipherLen = payloadLen + TagSize
	}

	baseSaltBg := make([]byte, saltBlockLen)
	p.FillPadding(0xffffffff, baseSaltBg)
	prefix := make([]byte, prefixLen)
	p.FillPadding(0, prefix)
	basePadding := make([]byte, padLen)
	p.FillPadding(0, basePadding)

	totalLen := saltBlockLen + prefixLen + HeaderCipherSize + padLen + payloadCipherLen
	pkt := make([]byte, totalLen)
	needCipher := HeaderCipherSize + payloadCipherLen
	cipherStream := make([]byte, 0, ((needCipher+63)/64)*64)

	var sumPrintable, sumPop, sumEntropy, sumMaxRun float64
	first6Hits := 0

	var seedBuf [16]byte
	var ctrBuf [68]byte
	for t := 0; t < trials; t++ {
		binary.LittleEndian.PutUint64(seedBuf[0:8], p.Namespaces.Profile)
		binary.LittleEndian.PutUint64(seedBuf[8:16], uint64(t))
		rnd := blake2b.Sum512(seedBuf[:])
		salt := rnd[:SaltSize]

		cipherStream = cipherStream[:0]
		copy(ctrBuf[:64], rnd[:])
		for ctr := uint32(0); len(cipherStream) < needCipher; ctr++ {
			binary.LittleEndian.PutUint32(ctrBuf[64:68], ctr)
			blk := blake2b.Sum512(ctrBuf[:])
			cipherStream = append(cipherStream, blk[:]...)
		}

		off := 0
		saltBlock := pkt[off : off+saltBlockLen]
		copy(saltBlock, baseSaltBg)
		p.WriteSaltBlock(salt, saltBlock)
		off += saltBlockLen

		copy(pkt[off:off+prefixLen], prefix)
		off += prefixLen

		copy(pkt[off:off+HeaderCipherSize], cipherStream[:HeaderCipherSize])
		off += HeaderCipherSize

		padding := pkt[off : off+padLen]
		copy(padding, basePadding)
		off += padLen

		if payloadCipherLen > 0 {
			payloadCipher := pkt[off : off+payloadCipherLen]
			copy(payloadCipher, cipherStream[HeaderCipherSize:HeaderCipherSize+payloadCipherLen])
			p.MixPaddingPayload(0, padding, payloadCipher)
		}

		printable := 0
		popBits := 0
		for _, b := range pkt {
			if b >= 0x20 && b <= 0x7e {
				printable++
			}
			popBits += bits.OnesCount8(b)
		}
		n := float64(totalLen)
		sumPrintable += float64(printable) / n
		sumPop += float64(popBits) / n
		sumEntropy += shannonEntropy(pkt)
		sumMaxRun += float64(maxPrintableRun(pkt))

		all6 := true
		for i := 0; i < 6 && i < len(pkt); i++ {
			if pkt[i] < 0x20 || pkt[i] > 0x7e {
				all6 = false
				break
			}
		}
		if all6 {
			first6Hits++
		}
	}

	shapingBytes := saltPrefixLen + prefixLen + padLen
	avgPrefix := float64(p.PrefixMinRecord+p.PrefixMaxRecord) / 2.0
	avgPad := float64(p.PadMin+p.PadMax) / 2.0
	steadyOverheadPct := ((avgPrefix + float64(HeaderCipherSize+TagSize) + avgPad/float64(p.PadInterval)) / float64(p.ChunkMax)) * 100.0
	ft := float64(trials)

	return Metrics{
		FirstPktLen:        totalLen,
		SaltBlockLen:       saltBlockLen,
		SaltPrefixLen:      saltPrefixLen,
		Prefix0Len:         prefixLen,
		Padding0Len:        padLen,
		StaticExposedBytes: saltPrefixLen + prefixLen,
		ShapingRatio:       float64(shapingBytes) / float64(totalLen),
		PrintableRatio:     sumPrintable / ft,
		AvgPopcount:        sumPop / ft,
		ShannonEntropy:     sumEntropy / ft,
		AvgMaxASCIIRun:     sumMaxRun / ft,
		First6PrintablePr:  float64(first6Hits) / ft,
		SteadyOverheadPct:  steadyOverheadPct,
		G1Ratio:            float64(p.G1) / float64(p.G1+p.G2+p.G3),
	}
}

// Evaluate checks p against rules and computes its 0..100 composite quality score.
func Evaluate(psk string, p *Profile, r Rules, simTrials int) Evaluation {
	var fails []string
	g1Ratio := float64(p.G1) / float64(p.G1+p.G2+p.G3)

	if p.Generator != r.Generator {
		fails = append(fails, fmt.Sprintf("generator=%d (要求 %d)", p.Generator, r.Generator))
	}
	if g1Ratio < r.G1RatioMin {
		fails = append(fails, fmt.Sprintf("g1占比=%.3f (要求 >= %.2f)", g1Ratio, r.G1RatioMin))
	}
	if p.G1 < r.G1Min {
		fails = append(fails, fmt.Sprintf("g1=%d (要求 >= %d)", p.G1, r.G1Min))
	}
	if p.MixMode != r.MixMode {
		fails = append(fails, fmt.Sprintf("mixMode=%d (要求 %d)", p.MixMode, r.MixMode))
	}
	if p.MixRounds < r.MixRoundsMin {
		fails = append(fails, fmt.Sprintf("mixRounds=%d (要求 >= %d)", p.MixRounds, r.MixRoundsMin))
	}
	if p.MixStride < r.MixStrideMin || p.MixStride > r.MixStrideMax {
		fails = append(fails, fmt.Sprintf("mixStride=%d (要求 [%d, %d])", p.MixStride, r.MixStrideMin, r.MixStrideMax))
	}
	if p.ChunkPolicy != r.ChunkPolicy {
		fails = append(fails, fmt.Sprintf("chunkPolicy=%d (要求 %d)", p.ChunkPolicy, r.ChunkPolicy))
	}
	if p.ChunkMax < r.ChunkMaxMin {
		fails = append(fails, fmt.Sprintf("chunkMax=%d (要求 >= %d)", p.ChunkMax, r.ChunkMaxMin))
	}
	if p.ChunkInitial < r.ChunkInitialMin {
		fails = append(fails, fmt.Sprintf("chunkInitial=%d (要求 >= %d)", p.ChunkInitial, r.ChunkInitialMin))
	}
	if p.FirstRecordCap < r.FirstRecordCapMin {
		fails = append(fails, fmt.Sprintf("firstRecordCap=%d (要求 >= %d)", p.FirstRecordCap, r.FirstRecordCapMin))
	}
	if p.ChunkStep < r.ChunkStepMin {
		fails = append(fails, fmt.Sprintf("chunkStep=%d (要求 >= %d)", p.ChunkStep, r.ChunkStepMin))
	}
	if p.ChunkJitter < r.ChunkJitterMin {
		fails = append(fails, fmt.Sprintf("chunkJitter=%d (要求 >= %d)", p.ChunkJitter, r.ChunkJitterMin))
	}
	if p.IdleResetSec < r.IdleResetMin || p.IdleResetSec > r.IdleResetMax {
		fails = append(fails, fmt.Sprintf("idleResetSec=%d (要求 [%d, %d])", p.IdleResetSec, r.IdleResetMin, r.IdleResetMax))
	}
	if p.WritePolicy != r.WritePolicy {
		fails = append(fails, fmt.Sprintf("writePolicy=%d (要求 %d)", p.WritePolicy, r.WritePolicy))
	}
	if p.WriteJitter < r.WriteJitterMin || p.WriteJitter > r.WriteJitterMax {
		fails = append(fails, fmt.Sprintf("writeJitter=%d (要求 [%d, %d])", p.WriteJitter, r.WriteJitterMin, r.WriteJitterMax))
	}
	if p.WriteJitterPct > r.WriteJitterPctMax {
		fails = append(fails, fmt.Sprintf("writeJitterPct=%d (要求 <= %d)", p.WriteJitterPct, r.WriteJitterPctMax))
	}
	if p.WriteFirst < r.WriteFirstMin {
		fails = append(fails, fmt.Sprintf("writeFirst=%d (要求 >= %d)", p.WriteFirst, r.WriteFirstMin))
	}
	if p.WriteSeq[0] < r.WriteSeq0Min || p.WriteSeq[0] > r.WriteSeq0Max {
		fails = append(fails, fmt.Sprintf("writeSeq[0]=%d (要求 [%d, %d])", p.WriteSeq[0], r.WriteSeq0Min, r.WriteSeq0Max))
	}
	if p.PadMin > r.PadMinMax {
		fails = append(fails, fmt.Sprintf("padMin=%d (要求 <= %d)", p.PadMin, r.PadMinMax))
	}
	if p.PadMax > r.PadMaxMax {
		fails = append(fails, fmt.Sprintf("padMax=%d (要求 <= %d)", p.PadMax, r.PadMaxMax))
	}
	if p.PadCount < r.PadCountMin {
		fails = append(fails, fmt.Sprintf("padCount=%d (要求 >= %d)", p.PadCount, r.PadCountMin))
	}
	if p.PadInterval < r.PadIntervalMin {
		fails = append(fails, fmt.Sprintf("padInterval=%d (要求 >= %d)", p.PadInterval, r.PadIntervalMin))
	}
	if p.SmallLimit < r.SmallLimitMin || p.SmallLimit > r.SmallLimitMax {
		fails = append(fails, fmt.Sprintf("smallLimit=%d (要求 [%d, %d])", p.SmallLimit, r.SmallLimitMin, r.SmallLimitMax))
	}
	if p.SaltBlockLen < r.SaltBlockMin || p.SaltBlockLen > r.SaltBlockMax {
		fails = append(fails, fmt.Sprintf("saltBlockLen=%d (要求 [%d, %d])", p.SaltBlockLen, r.SaltBlockMin, r.SaltBlockMax))
	}
	if p.MixRoundsHandshake < r.MixRoundsHSMin {
		fails = append(fails, fmt.Sprintf("mixRoundsHandshake=%d (要求 >= %d)", p.MixRoundsHandshake, r.MixRoundsHSMin))
	}
	if p.PrefixMinRecord > r.PrefixMinMax {
		fails = append(fails, fmt.Sprintf("prefixMinRecord=%d (要求 <= %d)", p.PrefixMinRecord, r.PrefixMinMax))
	}
	if p.PrefixMaxRecord > r.PrefixMaxMax {
		fails = append(fails, fmt.Sprintf("prefixMaxRecord=%d (要求 <= %d)", p.PrefixMaxRecord, r.PrefixMaxMax))
	}

	sim := SimulateFirstPacket(p, 24, simTrials)
	if sim.FirstPktLen > r.FirstPktLenMax {
		fails = append(fails, fmt.Sprintf("首包模拟长度=%dB (要求 <= %dB)", sim.FirstPktLen, r.FirstPktLenMax))
	}
	if sim.PrintableRatio < r.FirstPktPrintableMin {
		fails = append(fails, fmt.Sprintf("首包可打印ASCII占比=%.1f%% (要求 >= %.0f%%)", sim.PrintableRatio*100, r.FirstPktPrintableMin*100))
	}

	score := 0.0
	score += math.Min(15.0, math.Max(0.0, (g1Ratio-0.55)/0.20)*15.0)
	score += math.Min(10.0, math.Max(0.0, (sim.PrintableRatio-0.50)/0.16)*10.0)
	score += math.Min(12.0, math.Max(0.0, float64(p.ChunkMax-12000)/4383.0)*12.0)
	score += math.Min(8.0, math.Max(0.0, (1.5-sim.SteadyOverheadPct)/1.1)*8.0)
	score += math.Min(5.0, math.Max(0.0, float64(p.ChunkStep-1400)/1520.0)*5.0)
	switch {
	case p.MixStride <= 4:
		score += 9.0
	case p.MixStride <= 5:
		score += 6.5
	default:
		score += 4.0
	}
	if p.MixRounds == 3 {
		score += 6.0
	} else {
		score += 4.0
	}
	score += math.Max(0.0, 9.0*(1.0-math.Abs(float64(sim.FirstPktLen-820))/600.0))
	score += math.Min(6.0, math.Max(0.0, float64(p.WriteJitter-16)/64.0)*6.0)
	score += math.Max(0.0, 6.0*(1.0-math.Abs(float64(p.SaltBlockLen-68))/45.0))
	score += math.Min(6.0, math.Max(0.0, float64(110-p.PrefixMaxRecord)/65.0)*6.0)
	score += math.Min(4.0, math.Max(0.0, float64(p.PadInterval-4)/7.0)*4.0)
	score += math.Min(4.0, math.Max(0.0, float64(580-p.PadMax)/300.0)*4.0)

	return Evaluation{
		PSK:     psk,
		Length:  len(psk),
		Passed:  len(fails) == 0,
		Score:   math.Round(score*100) / 100,
		Fails:   fails,
		Metrics: sim,
		Profile: p,
	}
}
