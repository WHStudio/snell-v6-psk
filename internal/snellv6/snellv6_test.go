// SPDX-License-Identifier: GPL-3.0-or-later

package snellv6

import (
	"bytes"
	"context"
	cryptorand "crypto/rand"
	"encoding/hex"
	"testing"
	"time"
)

type goldenVector struct {
	psk               string
	gen               uint32
	mixMode           uint32
	chunkPolicy       uint32
	writePolicy       uint32
	nsProfile         uint64
	nsSalt            uint64
	saltBlockLen      int
	chunkMax          int
	padMin            int
	padMax            int
	g1, g2, g3        int
	seq0PrefixLen     int
	seq0Pad024B       int
	saltBgPrefix16Hex string
	seq0PrefixHex     string
}

// Golden vectors verified bit-for-bit against MetaCubeX/mihomo Alpha transport/snell/v6_profile.go.
var goldenVectors = []goldenVector{
	{
		psk:               "snell-v6-golden-vector-01-0123456789abcdefghijk",
		gen:               0,
		mixMode:           1,
		chunkPolicy:       1,
		writePolicy:       2,
		nsProfile:         2351373919974042237,
		nsSalt:            3242476681636417863,
		saltBlockLen:      80,
		chunkMax:          8866,
		padMin:            157,
		padMax:            730,
		g1:                125,
		g2:                41,
		g3:                86,
		seq0PrefixLen:     84,
		seq0Pad024B:       750,
		saltBgPrefix16Hex: "782e991d78e1721bc3879cc3e1d866b8",
		seq0PrefixHex:     "1c324c701a830d64262c0d380ec1a1b03885313286e00e7098700ec168e01c850e851a8368c10ec22685701cd0e089c23819d00e071cc12c2638c119681c0e231c853183e0c1341c130bc164a11c07c27085a107",
	},
	{
		psk:               "snell-v6-golden-vector-02-0123456789abcdefghijk",
		gen:               1,
		mixMode:           2,
		chunkPolicy:       0,
		writePolicy:       2,
		nsProfile:         13165116356119630590,
		nsSalt:            14357727460604415603,
		saltBlockLen:      112,
		chunkMax:          8643,
		padMin:            98,
		padMax:            428,
		g1:                87,
		g2:                95,
		g3:                18,
		seq0PrefixLen:     41,
		seq0Pad024B:       346,
		saltBgPrefix16Hex: "5a82945b34889e4f58397e95aa8e5824",
		seq0PrefixHex:     "45b5825433b79943333da1763b41998c40406768942722384bb0f88b9f2ecbb76f3351b02e718c23b3",
	},
	{
		psk:               "snell-v6-golden-vector-04-0123456789abcdefghijk",
		gen:               2,
		mixMode:           2,
		chunkPolicy:       2,
		writePolicy:       1,
		nsProfile:         7092069507538329693,
		nsSalt:            11780817420094539583,
		saltBlockLen:      90,
		chunkMax:          13532,
		padMin:            129,
		padMax:            415,
		g1:                88,
		g2:                67,
		g3:                39,
		seq0PrefixLen:     45,
		seq0Pad024B:       675,
		saltBgPrefix16Hex: "536076f74436e477a8c54364803889d9",
		seq0PrefixHex:     "f8d663c895748753a9c9803172f810b84790d5c8894289d0d038e7e1a6f612f021b45560e5c0c0a9d9f75341d9",
	},
	{
		psk:               "snell-v6-golden-vector-00-0123456789abcdefghijk",
		gen:               3,
		mixMode:           0,
		chunkPolicy:       2,
		writePolicy:       1,
		nsProfile:         3589995103099339624,
		nsSalt:            5318234181864882067,
		saltBlockLen:      79,
		chunkMax:          13419,
		padMin:            91,
		padMax:            276,
		g1:                56,
		g2:                50,
		g3:                67,
		seq0PrefixLen:     109,
		seq0Pad024B:       468,
		saltBgPrefix16Hex: "08b39431c676d8509f88573934543de4",
		seq0PrefixHex:     "6f97152fe296f21d4fa68630305d1b60c8c3b4a5f17d1edbf7393429155c18440ff7758f423612323330261a75a37bc0686354451136373797237ffab5fcf8a4af57d53739cdb25d0fe6c6fad503dba008393016b13d5e9b3783df9ad59c58373263354f82f6d23d6f46665a35",
	},
}

const knownPassingPSK = "vMcxEHLLWKRJVLQasmRFVRIsskpPhnOhHgYfkxmTkT8u20oz"

func TestGoldenVectorsMatchMihomo(t *testing.T) {
	for _, vec := range goldenVectors {
		p := DeriveProfile([]byte(vec.psk))
		if p.Generator != vec.gen || p.MixMode != vec.mixMode || p.ChunkPolicy != vec.chunkPolicy || p.WritePolicy != vec.writePolicy {
			t.Fatalf("psk=%s modes mismatch: got (%d,%d,%d,%d)", vec.psk, p.Generator, p.MixMode, p.ChunkPolicy, p.WritePolicy)
		}
		if p.Namespaces.Profile != vec.nsProfile || p.Namespaces.Salt != vec.nsSalt {
			t.Fatalf("psk=%s namespaces mismatch", vec.psk)
		}
		if p.SaltBlockLen != vec.saltBlockLen || p.ChunkMax != vec.chunkMax || p.PadMin != vec.padMin || p.PadMax != vec.padMax {
			t.Fatalf("psk=%s scalar mismatch", vec.psk)
		}
		if p.G1 != vec.g1 || p.G2 != vec.g2 || p.G3 != vec.g3 {
			t.Fatalf("psk=%s g1..g3 mismatch", vec.psk)
		}
		pref0 := p.RecordPrefixLen(0)
		if pref0 != vec.seq0PrefixLen {
			t.Fatalf("psk=%s pref0=%d want %d", vec.psk, pref0, vec.seq0PrefixLen)
		}
		pad0 := p.PaddingLen(0, 24, pref0, p.SaltBlockLen-SaltSize, p.SaltBlockLen)
		if pad0 != vec.seq0Pad024B {
			t.Fatalf("psk=%s pad0=%d want %d", vec.psk, pad0, vec.seq0Pad024B)
		}
		saltBg := make([]byte, p.SaltBlockLen)
		p.FillPadding(0xffffffff, saltBg)
		if got := hex.EncodeToString(saltBg[:16]); got != vec.saltBgPrefix16Hex {
			t.Fatalf("psk=%s saltBg=%s want %s", vec.psk, got, vec.saltBgPrefix16Hex)
		}
		prefBytes := make([]byte, pref0)
		p.FillPadding(0, prefBytes)
		if got := hex.EncodeToString(prefBytes); got != vec.seq0PrefixHex {
			t.Fatalf("psk=%s seq0Prefix=%s want %s", vec.psk, got, vec.seq0PrefixHex)
		}
	}
}

func TestSaltBlockRoundTrip(t *testing.T) {
	for _, vec := range goldenVectors {
		p := DeriveProfile([]byte(vec.psk))
		salt := make([]byte, SaltSize)
		_, _ = cryptorand.Read(salt)
		block := make([]byte, p.SaltBlockLen)
		p.FillPadding(0xffffffff, block)
		p.WriteSaltBlock(salt, block)
		extracted := p.ExtractSalt(block)
		if !bytes.Equal(salt, extracted[:]) {
			t.Fatalf("salt roundtrip failed for %s", vec.psk)
		}
	}
}

func TestMixPaddingPayloadInvolution(t *testing.T) {
	for _, vec := range goldenVectors {
		p := DeriveProfile([]byte(vec.psk))
		origPad := make([]byte, 300)
		origPay := make([]byte, 700)
		_, _ = cryptorand.Read(origPad)
		_, _ = cryptorand.Read(origPay)
		pad := append([]byte(nil), origPad...)
		pay := append([]byte(nil), origPay...)
		p.MixPaddingPayload(7, pad, pay)
		p.MixPaddingPayload(7, pad, pay)
		if !bytes.Equal(pad, origPad) || !bytes.Equal(pay, origPay) {
			t.Fatalf("mix involution failed for %s", vec.psk)
		}
	}
}

func TestValidatePSK(t *testing.T) {
	if err := ValidatePSK([]byte("short")); err == nil {
		t.Fatal("expected error for short PSK")
	}
	if err := ValidatePSK(make([]byte, 256)); err == nil {
		t.Fatal("expected error for >255B PSK")
	}
	if err := ValidatePSK([]byte(knownPassingPSK)); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestFastScreenMatchesEvaluate(t *testing.T) {
	r := DefaultRules()
	var buf [24 + 48]byte
	copy(buf[:24], v6ProfileSeed[:])
	copy(buf[24:], knownPassingPSK)
	if !FastScreenDefault(buf[:], r) {
		t.Fatal("knownPassingPSK must pass FastScreenDefault")
	}
	ev := Evaluate(knownPassingPSK, DeriveProfile([]byte(knownPassingPSK)), r, 16)
	if !ev.Passed || len(ev.Fails) != 0 {
		t.Fatalf("knownPassingPSK must pass Evaluate, fails=%v", ev.Fails)
	}
	if ev.Score < 79.0 || ev.Score > 81.5 {
		t.Fatalf("unexpected score %.2f for knownPassingPSK", ev.Score)
	}
}

func TestMineEndToEnd(t *testing.T) {
	// Relax thresholds slightly so concurrent mining finishes in milliseconds even under -race on CI.
	r := DefaultRules()
	r.G1RatioMin = 0.40
	r.G1Min = 40
	r.MixRoundsMin = 1
	r.MixStrideMax = 13
	r.ChunkMaxMin = 8192
	r.ChunkInitialMin = 512
	r.FirstRecordCapMin = 256
	r.ChunkStepMin = 1024
	r.ChunkJitterMin = 16
	r.IdleResetMin = 12
	r.IdleResetMax = 90
	r.WriteJitterMin = 8
	r.WriteJitterMax = 96
	r.WriteJitterPctMax = 48
	r.WriteSeq0Min = 360
	r.WriteSeq0Max = 1460
	r.PadMinMax = 160
	r.PadMaxMax = 730
	r.PadCountMin = 2
	r.PadIntervalMin = 2
	r.SmallLimitMin = 96
	r.SmallLimitMax = 768
	r.SaltBlockMin = 32
	r.SaltBlockMax = 144
	r.MixRoundsHSMin = 1
	r.PrefixMinMax = 80
	r.PrefixMaxMax = 128
	r.FirstPktLenMax = 4096
	r.FirstPktPrintableMin = 0.30

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	res, err := Mine(ctx, MineOptions{
		Count:     2,
		PoolSize:  3,
		PSKLength: 48,
		Rules:     r,
	})
	if err != nil {
		t.Fatalf("Mine failed: %v", err)
	}
	if len(res.Results) != 2 {
		t.Fatalf("expected 2 results, got %d", len(res.Results))
	}
	for _, ev := range res.Results {
		if len(ev.PSK) != 48 || !ev.Passed {
			t.Fatalf("invalid mined PSK: len=%d passed=%v fails=%v", len(ev.PSK), ev.Passed, ev.Fails)
		}
	}
	if res.Results[0].Score < res.Results[1].Score {
		t.Fatalf("results not sorted descending: %.2f < %.2f", res.Results[0].Score, res.Results[1].Score)
	}
	t.Logf("Mined 2 48-char PSKs (top score=%.2f) after %d checks in %.3fs",
		res.Results[0].Score, res.Tested, res.Elapsed.Seconds())
}

func BenchmarkFastScreen(b *testing.B) {
	r := DefaultRules()
	rng := newSeededChaCha8()
	var buf [24 + 48]byte
	copy(buf[:24], v6ProfileSeed[:])
	pskSlice := buf[24:]
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		fillRandomAlnum(rng, pskSlice)
		_ = FastScreenDefault(buf[:], r)
	}
}
