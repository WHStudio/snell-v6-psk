// SPDX-License-Identifier: GPL-3.0-or-later

package snellv6

import (
	"context"
	cryptorand "crypto/rand"
	"encoding/binary"
	"math/bits"
	mathrand "math/rand/v2"
	"runtime"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/blake2b"
)

var (
	nsConstProfile uint64
	nsConstPrefix  uint64
	nsConstMix     uint64
	nsConstChunk   uint64
	nsConstWrite   uint64
	gen0Const      uint64
	alnumLookup    [248]byte
)

func init() {
	mul := v6DomainMul
	nsAdd := v6NamespaceAdd
	gamma := v6GoldenGamma
	nsConstProfile = uint64(v6LabelProfileID)*mul ^ (v6NSSeedProfile + nsAdd)
	nsConstPrefix = uint64(v6LabelPadding)*mul ^ (v6NSSeedPrefix + nsAdd)
	nsConstMix = uint64(v6LabelMixMode)*mul ^ (v6NSSeedMix + nsAdd)
	nsConstChunk = uint64(v6LabelChunkPolicy)*mul ^ (v6NSSeedChunk + nsAdd)
	nsConstWrite = uint64(v6LabelWritePolicy)*mul ^ (v6NSSeedWrite + nsAdd)
	gen0Const = v6AddB ^ (uint64(v6LabelGenerator) * gamma) ^ v6AddA

	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
	for i := range alnumLookup {
		alnumLookup[i] = alphabet[i%62]
	}
}

// FastScreenDefault runs the zero-allocation 5-layer short-circuit check against DefaultRules.
// input must be [v6ProfileSeed(24B) || psk]. Returns true iff the candidate passes all static
// hard gates and should proceed to full Profile derivation + first-packet simulation.
func FastScreenDefault(input []byte, r Rules) bool {
	secret := blake2b.Sum256(input)
	s0 := binary.LittleEndian.Uint64(secret[0:8])
	s1 := binary.LittleEndian.Uint64(secret[8:16])
	s2 := binary.LittleEndian.Uint64(secret[16:24])
	s3 := binary.LittleEndian.Uint64(secret[24:32])

	baseMix := s0 ^ (s1 + v6GoldenGamma) ^ bits.RotateLeft64(s2, 17) ^ bits.RotateLeft64(s3, -11)

	// --- Layer 1: nsProfile + generator == 1 (rejects 75% immediately) ---
	nsProf := v6SplitMix64(nsConstProfile ^ baseMix)
	gy := v6SplitMix64(nsProf ^ gen0Const)
	if uint32(gy^(gy>>32))&3 != r.Generator {
		return false
	}

	g1 := 0x18 + int(v6PRF32Fold(nsProf, v6LabelGenerator, 0, 1)%105)
	if g1 < r.G1Min {
		return false
	}
	g2 := 0x10 + int(v6PRF32Fold(nsProf, v6LabelGenerator, 0, 2)%81)
	g3 := 0x10 + int(v6PRF32Fold(nsProf, v6LabelGenerator, 0, 3)%81)
	if float64(g1)/float64(g1+g2+g3) < r.G1RatioMin {
		return false
	}

	padMin := 0x18 + int(v6PRF32Fold(nsProf, v6LabelPadMin, 0, 0)%137)
	if padMin > r.PadMinMax {
		return false
	}
	padMax := min(padMin+0xa0+int(v6PRF32Fold(nsProf, v6LabelPadMax, 0, 0)%801), v6MaxExtraPadding)
	if padMax > r.PadMaxMax {
		return false
	}
	padInterval := 2 + v6PRF32Fold(nsProf, v6LabelPadInterval, 0, 0)%10
	if padInterval < r.PadIntervalMin {
		return false
	}
	padCount := 2 + v6PRF32Fold(nsProf, v6LabelPadCount, 0, 0)%7
	if padCount < r.PadCountMin {
		return false
	}
	smallLimit := 0x60 + int(v6PRF32Fold(nsProf, v6LabelSmallLimit, 0, 0)%673)
	if smallLimit < r.SmallLimitMin || smallLimit > r.SmallLimitMax {
		return false
	}
	idleReset := 0x0c + int(v6PRF32Fold(nsProf, v6LabelIdleReset, 0, 0)%79)
	if idleReset < r.IdleResetMin || idleReset > r.IdleResetMax {
		return false
	}

	// --- Layer 2: nsMix ---
	nsMix := v6SplitMix64(nsConstMix ^ baseMix)
	if v6PRF32Fold(nsMix, v6LabelMixMode, 0, 0)%3 != r.MixMode {
		return false
	}
	mixRounds := 1 + v6PRF32Fold(nsMix, v6LabelMixRounds, 0, 0)%3
	if mixRounds < r.MixRoundsMin {
		return false
	}
	mixStride := 2 + int(v6PRF32Fold(nsMix, v6LabelMixStride, 0, 0)%12)
	if mixStride < r.MixStrideMin || mixStride > r.MixStrideMax {
		return false
	}
	mixRoundsHS := 1 + v6PRF32Fold(nsMix, v6LabelMixRounds, 0, uint64(v6MixHandshakeDomain))%4
	if mixRoundsHS < r.MixRoundsHSMin {
		return false
	}

	// --- Layer 3: nsChunk ---
	nsChunk := v6SplitMix64(nsConstChunk ^ baseMix)
	if v6PRF32Fold(nsChunk, v6LabelChunkPolicy, 0, 0)%3 != r.ChunkPolicy {
		return false
	}
	chunkInitial := max(0x60, min(0x200+int(v6PRF32Fold(nsChunk, v6LabelChunkInitial, 0, 0)%949), 0x05b4))
	if chunkInitial < r.ChunkInitialMin {
		return false
	}
	chunkMax := max(0x2000+int(v6PRF32Fold(nsChunk, v6LabelChunkMax, 0, 0)%8192), chunkInitial)
	if chunkMax < r.ChunkMaxMin {
		return false
	}
	firstCap := max(0x100, min(0x100+int(v6PRF32Fold(nsChunk, v6LabelChunkFirstCap, 0, uint64(v6ChunkInitialDomain))%513), min(chunkInitial, 0x300)))
	if firstCap < r.FirstRecordCapMin {
		return false
	}
	chunkStep := min(0x400+int(v6PRF32Fold(nsChunk, v6LabelChunkStep, 0, 0)%3073), 0x0b68)
	if chunkStep < r.ChunkStepMin {
		return false
	}
	chunkJitter := min(0x10+int(v6PRF32Fold(nsChunk, v6LabelChunkJitter, 0, 0)%177), 0x0b6)
	if chunkJitter < r.ChunkJitterMin {
		return false
	}

	// --- Layer 4: nsWrite ---
	nsWrite := v6SplitMix64(nsConstWrite ^ baseMix)
	if v6PRF32Fold(nsWrite, v6LabelWritePolicy, 0, 0)%3 != r.WritePolicy {
		return false
	}
	writeSeq0 := 0x168 + int(v6PRF32Fold(nsWrite, v6LabelWriteSeq, 0, 0)%1101)
	if writeSeq0 < r.WriteSeq0Min || writeSeq0 > r.WriteSeq0Max {
		return false
	}
	writeJitter := 0x08 + int(v6PRF32Fold(nsWrite, v6LabelWriteJitter, 0, 0)%89)
	if writeJitter < r.WriteJitterMin || writeJitter > r.WriteJitterMax {
		return false
	}
	writeJitterPct := 8 + int(v6PRF32Fold(nsWrite, v6LabelWritePolicy, 0, 0x504c)%41)
	if writeJitterPct > r.WriteJitterPctMax {
		return false
	}
	writeFirst := 4 + v6PRF32Fold(nsWrite, v6LabelWriteFirst, 0, 0)%5
	if writeFirst < r.WriteFirstMin {
		return false
	}

	// --- Layer 5: nsPrefix ---
	nsPrefix := v6SplitMix64(nsConstPrefix ^ baseMix)
	pminRec := 0x08 + int(v6PRF32Fold(nsPrefix, v6LabelPrefixMin, 0, 0)%73)
	if pminRec > r.PrefixMinMax {
		return false
	}
	pmaxRec := min(pminRec+0x10+int(v6PRF32Fold(nsPrefix, v6LabelPrefixMax, 0, 0)%145), 0x80)
	if pmaxRec > r.PrefixMaxMax {
		return false
	}
	pminHS := 0x10 + int(v6PRF32Fold(nsPrefix, v6LabelPrefixMin, 0, uint64(v6HandshakeDomain))%81)
	pmaxHS := min(pminHS+0x10+int(v6PRF32Fold(nsPrefix, v6LabelPrefixMax, 0, uint64(v6HandshakeDomain))%145), 0x80)
	pminHS = min(pminHS, pmaxHS)
	saltPrefixLen := pminHS + int(v6PRF32Fold(nsPrefix, v6LabelRecordPrefix, 0, uint64(v6HandshakeDomain))%uint32(pmaxHS-pminHS+1))
	saltBlockLen := SaltSize + saltPrefixLen
	if saltBlockLen < r.SaltBlockMin || saltBlockLen > r.SaltBlockMax {
		return false
	}

	return true
}

// MineOptions configures concurrent PSK generation and screening.
type MineOptions struct {
	Count      int
	PoolSize   int
	PSKLength  int
	Workers    int
	SimTrials  int
	Duration   time.Duration
	Rules      Rules
	OnProgress func(tested uint64, hits int, bestScore float64, elapsed time.Duration, remain time.Duration)
}

// MineResult holds the top-scoring PSKs and search statistics.
type MineResult struct {
	Tested     uint64        `json:"tested"`
	ElapsedSec float64       `json:"elapsed_sec"`
	RatePerSec float64       `json:"rate_per_sec"`
	TotalHits  int           `json:"total_hits"`
	Results    []Evaluation  `json:"results"`
	Elapsed    time.Duration `json:"-"`
}

// fillRandomAlnum fills dst with unbiased [A-Za-z0-9] bytes from rng using rejection sampling (<248).
func fillRandomAlnum(rng *mathrand.ChaCha8, dst []byte) {
	i := 0
	for i < len(dst) {
		v := rng.Uint64()
		for k := 0; k < 8 && i < len(dst); k++ {
			b := byte(v)
			v >>= 8
			if b < 248 {
				dst[i] = alnumLookup[b]
				i++
			}
		}
	}
}

func newSeededChaCha8() *mathrand.ChaCha8 {
	var seed [32]byte
	if _, err := cryptorand.Read(seed[:]); err != nil {
		panic("crypto/rand failed: " + err.Error())
	}
	return mathrand.NewChaCha8(seed)
}

// Mine launches parallel zero-allocation workers to find high-scoring Snell v6 PSKs.
func Mine(ctx context.Context, opts MineOptions) (MineResult, error) {
	if opts.PSKLength == 0 {
		opts.PSKLength = DefaultPSKLength
	}
	if opts.PSKLength < MinPSKLength || opts.PSKLength > MaxPSKLength {
		return MineResult{}, ValidatePSK(make([]byte, opts.PSKLength))
	}
	if opts.Count <= 0 {
		opts.Count = 1
	}
	targetHits := max(opts.Count, opts.PoolSize)
	if opts.Workers <= 0 {
		opts.Workers = runtime.NumCPU()
	}
	if opts.SimTrials <= 0 {
		opts.SimTrials = 8
	}

	mineCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	var tested atomic.Uint64
	var hitsMu sync.Mutex
	var hits []Evaluation
	var bestScore float64
	hitNotify := make(chan struct{}, 64)

	start := time.Now()
	var deadline time.Time
	if opts.Duration > 0 {
		deadline = start.Add(opts.Duration)
	}

	var wg sync.WaitGroup
	for w := 0; w < opts.Workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			rng := newSeededChaCha8()
			var input [24 + MaxPSKLength]byte
			copy(input[:24], v6ProfileSeed[:])
			fullSlice := input[:24+opts.PSKLength]
			pskSlice := input[24 : 24+opts.PSKLength]

			const batchFlush = 8192
			const reseedEvery = 1 << 20 // re-seed from OS CSPRNG every ~1M candidates
			var localCount uint64
			var sinceReseed uint64

			for {
				if mineCtx.Err() != nil {
					if localCount > 0 {
						tested.Add(localCount)
					}
					return
				}
				fillRandomAlnum(rng, pskSlice)
				localCount++
				sinceReseed++
				if sinceReseed >= reseedEvery {
					rng = newSeededChaCha8()
					sinceReseed = 0
				}

				if FastScreenDefault(fullSlice, opts.Rules) {
					pskStr := string(pskSlice)
					prof := DeriveProfile(pskSlice)
					eval := Evaluate(pskStr, prof, opts.Rules, opts.SimTrials)
					if eval.Passed {
						tested.Add(localCount)
						localCount = 0

						hitsMu.Lock()
						hits = append(hits, eval)
						if eval.Score > bestScore {
							bestScore = eval.Score
						}
						nHits := len(hits)
						hitsMu.Unlock()

						select {
						case hitNotify <- struct{}{}:
						default:
						}

						if opts.Duration <= 0 && nHits >= targetHits {
							cancel()
							return
						}
					}
				}

				if localCount >= batchFlush {
					tested.Add(localCount)
					localCount = 0
				}
			}
		}()
	}

	// Coordinator loop for timed mode and progress reporting
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()

	doneCh := make(chan struct{})
	go func() {
		wg.Wait()
		close(doneCh)
	}()

	emitProgress := func() {
		if opts.OnProgress == nil {
			return
		}
		hitsMu.Lock()
		nHits := len(hits)
		best := bestScore
		hitsMu.Unlock()
		now := time.Now()
		var remain time.Duration
		if opts.Duration > 0 && now.Before(deadline) {
			remain = deadline.Sub(now)
		}
		opts.OnProgress(tested.Load(), nHits, best, now.Sub(start), remain)
	}

	var timerCh <-chan time.Time
	var timer *time.Timer
	if opts.Duration > 0 {
		timer = time.NewTimer(opts.Duration)
		defer timer.Stop()
		timerCh = timer.C
	}

loop:
	for {
		select {
		case <-doneCh:
			break loop
		case <-ctx.Done():
			cancel()
			<-doneCh
			break loop
		case <-hitNotify:
			emitProgress()
			if opts.Duration > 0 && time.Now().After(deadline) {
				hitsMu.Lock()
				enough := len(hits) >= opts.Count
				hitsMu.Unlock()
				if enough {
					cancel()
					<-doneCh
					break loop
				}
			}
		case <-timerCh:
			hitsMu.Lock()
			enough := len(hits) >= opts.Count
			hitsMu.Unlock()
			if enough {
				cancel()
				<-doneCh
				break loop
			}
			// Keep mining until at least opts.Count hits are found
			timerCh = nil
		case <-ticker.C:
			emitProgress()
		}
	}

	elapsed := time.Since(start)
	totalTested := tested.Load()
	hitsMu.Lock()
	totalHits := len(hits)
	sort.Slice(hits, func(i, j int) bool {
		return hits[i].Score > hits[j].Score
	})
	if len(hits) > opts.Count {
		hits = hits[:opts.Count]
	}
	resHits := make([]Evaluation, len(hits))
	copy(resHits, hits)
	hitsMu.Unlock()

	rate := 0.0
	if elapsed > 0 {
		rate = float64(totalTested) / elapsed.Seconds()
	}
	return MineResult{
		Tested:     totalTested,
		ElapsedSec: float64(elapsed.Milliseconds()) / 1000.0,
		RatePerSec: rate,
		TotalHits:  totalHits,
		Results:    resHits,
		Elapsed:    elapsed,
	}, nil
}
