# snell-v6-psk

English | [简体中文](README.md)

A fast, zero-dependency **native Go binary** to generate, screen, and audit **Snell v6 PSKs** based on their derived traffic-shaping profile (`v6Profile`). Static binaries (`CGO_ENABLED=0`) build cleanly for **Windows, macOS (Intel & Apple Silicon), and Linux (amd64 & arm64)**.

All derivation constants and algorithms are verified bit-for-bit against [MetaCubeX/mihomo](https://github.com/MetaCubeX/mihomo) (`Alpha` branch `transport/snell/v6_profile.go`).

---

## Highlights

- **Zero-Allocation Mining Hot Path**: `0 B/op, 0 allocs/op` across a 5-layer short-circuit filter—achieving **~10M PSKs/sec** on a modest 4-vCPU VM (and **30M–60M+ PSKs/sec** on modern multi-core desktops), finding a 1-in-18.7M elite 27/27 compliant 48-char PSK in **1–3 seconds**.
- **Single Static Binary**: No Python, no shared libraries, no runtime setup.
- **CSPRNG-Backed**: Per-worker `ChaCha8` seeded from OS `crypto/rand` (re-seeded every ~1M candidates), unbiased rejection sampling over `[A-Za-z0-9]` (default 48 chars ≈ 285.8 bits entropy).
- **Full Audit & First-Packet Simulation**: Evaluates all 27 hard gates plus simulated 24B CONNECT wire-level stats (packet length, printable ASCII ratio, popcount, Shannon entropy, max ASCII run, cross-connection static byte exposure, and steady-state overhead).

---

## Quick Start

Download a prebuilt binary from [Releases](../../releases) or build from source (`make build`):

```bash
# Generate 1 compliant 48-char PSK (~1–3s)
./snell-v6-psk generate

# Mine continuously for 30 seconds and print the Top 5 highest-scoring PSKs
./snell-v6-psk generate -n 5 --seconds 30

# Audit existing PSK(s) or a batch file (# comments supported)
./snell-v6-psk inspect "your-existing-snell-v6-psk"
./snell-v6-psk inspect -f psks.txt --json

# Inspect the 27 built-in thresholds or dump raw profile JSON
./snell-v6-psk rules
./snell-v6-psk dump "your-psk"
```

---

## Building from Source

Requires Go 1.24+:

```bash
make build       # build native static binary for current OS/arch
make build-all   # cross-compile all 6 targets (linux/darwin/windows × amd64/arm64) + SHA256SUMS.txt
make test        # run unit tests with -race (includes mihomo golden vectors)
make bench       # run zero-allocation hot-path benchmark
```

Pushing a tag `v*` triggers `.github/workflows/release.yml` to automatically build and publish all 6 platform binaries to GitHub Releases.

---

## Credits & License

- Derivation constants and protocol layout follow [MetaCubeX/mihomo](https://github.com/MetaCubeX/mihomo) and [SagerNet/sing-snell](https://github.com/SagerNet/sing-snell).
- Licensed under **GNU General Public License v3.0 or later (`GPL-3.0-or-later`)**. See [LICENSE](LICENSE).
