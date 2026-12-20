// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"bufio"
	"context"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"runtime"
	"strings"
	"syscall"
	"time"

	"snell-v6-psk/internal/snellv6"
)

// Version is overridden at build time via -ldflags "-X main.Version=...".
var Version = "1.0.0"

var (
	genNames = [4]string{
		"0 (受控 Popcount)",
		"1 (三段加权: 可打印ASCII + UTF-8续字节 + 高位)",
		"2 (低半字节 0..9 截断)",
		"3 (准周期 Motif + ASCII 数字)",
	}
	mixNames = [3]string{
		"0 (固定步长)",
		"1 (交替块交换)",
		"2 (PRF动态偏移步长)",
	}
	chunkNames = [3]string{
		"0 (严格线性递增)",
		"1 (8桶随机选择)",
		"2 (线性爬坡 + 连续抖动)",
	}
	writeNames = [3]string{
		"0 (离散桶/序列, 无抖动)",
		"1 (离散桶/序列, 无抖动)",
		"2 (桶/序列 + ±writeJitter连续抖动)",
	}
)

func main() {
	os.Exit(run(os.Args[1:]))
}

func run(args []string) int {
	if len(args) == 0 {
		printUsage()
		return 2
	}

	switch args[0] {
	case "-h", "--help", "help":
		printUsage()
		return 0
	case "-V", "--version", "version":
		fmt.Printf("snell-v6-psk %s (%s/%s, %s)\n", Version, runtime.GOOS, runtime.GOARCH, runtime.Version())
		return 0
	case "generate", "gen":
		return cmdGenerate(args[1:])
	case "inspect", "check":
		return cmdInspect(args[1:])
	case "rules":
		return cmdRules(args[1:])
	case "dump":
		return cmdDump(args[1:])
	default:
		fmt.Fprintf(os.Stderr, "未知子命令: %s\n\n", args[0])
		printUsage()
		return 2
	}
}

func printUsage() {
	fmt.Printf(`snell-v6-psk %s — Snell v6 高分 PSK 生成与流量特征筛查工具 (对齐 MetaCubeX/mihomo)

用法:
  snell-v6-psk <command> [flags]

子命令:
  generate (gen)    生成并筛选 100%% 落入推荐参数组合的高分 PSK（默认 48 位字母数字）
  inspect  (check)  审计/筛查已有 PSK 的流量特征与首包仿真表现
  rules             查看当前内置的 27 项推荐硬性门禁阈值
  dump              导出单个 PSK 的完整 Profile 原始字段 (JSON)
  version           显示版本与编译平台信息

示例:
  snell-v6-psk generate                         # 快速生成 1 条 48 位优质 PSK
  snell-v6-psk generate -n 5 --seconds 30       # 满速挖掘 30 秒，输出最高分 Top 5
  snell-v6-psk generate -n 3 --pool 10 --json   # 凑齐 10 条达标候选，JSON 输出 Top 3
  snell-v6-psk inspect "你的PSK"                 # 审计单条 PSK
  snell-v6-psk inspect -f psks.txt              # 从文本文件批量审计
`, Version)
}

func cmdGenerate(args []string) int {
	fs := flag.NewFlagSet("generate", flag.ContinueOnError)
	count := fs.Int("n", 1, "输出最优 PSK 数量")
	length := fs.Int("l", snellv6.DefaultPSKLength, "生成 PSK 长度 (12~255)")
	pool := fs.Int("pool", 1, "候选池大小，从池中按综合评分择优")
	seconds := fs.Float64("seconds", 0, "定时持续筛选秒数，到期后输出最高分 Top-N")
	workers := fs.Int("w", 0, "并发核心数 (默认全部 CPU 核心)")
	asJSON := fs.Bool("json", false, "以 JSON 格式输出结果")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	if *length < snellv6.MinPSKLength || *length > snellv6.MaxPSKLength {
		fmt.Fprintf(os.Stderr, "[!] PSK 长度必须在 %d~%d 字节之间\n", snellv6.MinPSKLength, snellv6.MaxPSKLength)
		return 2
	}
	if *count < 1 {
		fmt.Fprintln(os.Stderr, "[!] -n 必须 >= 1")
		return 2
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	opts := snellv6.MineOptions{
		Count:     *count,
		PoolSize:  max(*count, *pool),
		PSKLength: *length,
		Workers:   *workers,
		SimTrials: 8,
		Duration:  time.Duration(*seconds * float64(time.Second)),
		Rules:     snellv6.DefaultRules(),
	}

	if !*asJSON {
		opts.OnProgress = func(tested uint64, hits int, bestScore float64, elapsed, remain time.Duration) {
			rate := float64(tested) / max(elapsed.Seconds(), 1e-6)
			if opts.Duration > 0 {
				fmt.Fprintf(os.Stderr, "[*] 筛选中: 已检测 %s 个 (%s/s) | 已命中 %d 条 (最高 %.2f) | 剩余 %.0fs\n",
					formatComma(tested), formatComma(uint64(rate)), hits, bestScore, remain.Seconds())
			} else {
				fmt.Fprintf(os.Stderr, "[*] 筛选中: 已检测 %s 个 %d 位 PSK (%s/s) | 已命中 %d/%d\n",
					formatComma(tested), opts.PSKLength, formatComma(uint64(rate)), hits, max(opts.Count, opts.PoolSize))
			}
		}
	}

	res, err := snellv6.Mine(ctx, opts)
	if err != nil {
		fmt.Fprintf(os.Stderr, "[!] 生成失败: %v\n", err)
		return 1
	}

	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(res)
		return 0
	}

	fmt.Printf("[+] 筛选完成: 共检测 %s 个 %d 位 PSK，命中 %d 条，耗时 %.2fs (%s PSKs/s)\n",
		formatComma(res.Tested), *length, res.TotalHits, res.Elapsed.Seconds(), formatComma(uint64(res.RatePerSec)))
	for i, ev := range res.Results {
		fmt.Printf("\n>>> Top #%d\n", i+1)
		fmt.Println(formatReport(ev))
	}
	if len(res.Results) == 0 {
		return 1
	}
	return 0
}

func cmdInspect(args []string) int {
	fs := flag.NewFlagSet("inspect", flag.ContinueOnError)
	filePath := fs.String("f", "", "从文本文件批量读取 PSK（每行一个，支持 # 注释）")
	asJSON := fs.Bool("json", false, "以 JSON 格式输出结果")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	psks := append([]string(nil), fs.Args()...)
	if *filePath != "" {
		fromFile, err := loadPSKsFromFile(*filePath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "[!] 读取文件失败: %v\n", err)
			return 2
		}
		psks = append(psks, fromFile...)
	}
	if len(psks) == 0 {
		fmt.Fprintln(os.Stderr, "[!] 请通过参数或 -f 提供至少一个 PSK")
		return 2
	}

	rules := snellv6.DefaultRules()
	var results []snellv6.Evaluation
	allOK := true
	for _, pskStr := range psks {
		raw := []byte(pskStr)
		if err := snellv6.ValidatePSK(raw); err != nil {
			fmt.Fprintf(os.Stderr, "[!] %v: %s\n", err, pskStr)
			allOK = false
			continue
		}
		prof := snellv6.DeriveProfile(raw)
		ev := snellv6.Evaluate(pskStr, prof, rules, 16)
		if !ev.Passed {
			allOK = false
		}
		if *asJSON {
			results = append(results, ev)
		} else {
			fmt.Println(formatReport(ev))
		}
	}
	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(results)
	}
	if !allOK {
		return 1
	}
	return 0
}

func cmdRules(args []string) int {
	fs := flag.NewFlagSet("rules", flag.ContinueOnError)
	asJSON := fs.Bool("json", false, "以 JSON 格式输出")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	r := snellv6.DefaultRules()
	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(r)
		return 0
	}
	raw, _ := json.Marshal(r)
	var kv map[string]any
	_ = json.Unmarshal(raw, &kv)
	fmt.Println("Snell v6 推荐高质量参数组合 (27 项硬性门禁):")
	order := []string{
		"generator", "g1_ratio_min", "g1_min",
		"mix_mode", "mix_rounds_min", "mix_stride_min", "mix_stride_max",
		"chunk_policy", "chunk_max_min", "chunk_initial_min", "first_record_cap_min", "chunk_step_min", "chunk_jitter_min", "idle_reset_min", "idle_reset_max",
		"write_policy", "write_jitter_min", "write_jitter_max", "write_jitter_pct_max", "write_first_min", "write_seq0_min", "write_seq0_max",
		"pad_min_max", "pad_max_max", "pad_count_min", "pad_interval_min", "small_limit_min", "small_limit_max",
		"salt_block_min", "salt_block_max", "mix_rounds_hs_min", "prefix_min_max", "prefix_max_max",
		"first_pkt_len_max", "first_pkt_printable_min",
	}
	for _, k := range order {
		fmt.Printf("  %-26s = %v\n", k, kv[k])
	}
	return 0
}

func cmdDump(args []string) int {
	if len(args) != 1 {
		fmt.Fprintln(os.Stderr, "用法: snell-v6-psk dump <psk>")
		return 2
	}
	raw := []byte(args[0])
	if err := snellv6.ValidatePSK(raw); err != nil {
		fmt.Fprintf(os.Stderr, "[!] %v\n", err)
		return 2
	}
	p := snellv6.DeriveProfile(raw)
	pref0 := p.RecordPrefixLen(0)
	pad0 := p.PaddingLen(0, 24, pref0, p.SaltBlockLen-snellv6.SaltSize, p.SaltBlockLen)
	saltBg := make([]byte, p.SaltBlockLen)
	p.FillPadding(0xffffffff, saltBg)
	prefBytes := make([]byte, pref0)
	p.FillPadding(0, prefBytes)

	type dumpOut struct {
		*snellv6.Profile
		Seq0PrefixLen     int    `json:"seq0_prefix_len"`
		Seq0PaddingLen24B int    `json:"seq0_padding_len_24b"`
		SaltBgHex         string `json:"salt_bg_hex"`
		Seq0PrefixHex     string `json:"seq0_prefix_hex"`
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	_ = enc.Encode(dumpOut{
		Profile:           p,
		Seq0PrefixLen:     pref0,
		Seq0PaddingLen24B: pad0,
		SaltBgHex:         hex.EncodeToString(saltBg),
		Seq0PrefixHex:     hex.EncodeToString(prefBytes),
	})
	return 0
}

func loadPSKsFromFile(path string) ([]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var list []string
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line != "" && !strings.HasPrefix(line, "#") {
			list = append(list, line)
		}
	}
	return list, sc.Err()
}

func formatComma(n uint64) string {
	s := fmt.Sprintf("%d", n)
	if len(s) <= 3 {
		return s
	}
	var b strings.Builder
	rem := len(s) % 3
	if rem > 0 {
		b.WriteString(s[:rem])
		if len(s) > rem {
			b.WriteByte(',')
		}
	}
	for i := rem; i < len(s); i += 3 {
		if i > rem {
			b.WriteByte(',')
		}
		b.WriteString(s[i : i+3])
	}
	return b.String()
}

func formatReport(ev snellv6.Evaluation) string {
	p := ev.Profile
	m := ev.Metrics
	status := "PASS (100% 落入推荐组合)"
	if !ev.Passed {
		status = fmt.Sprintf("FAIL (%d 项未达标)", len(ev.Fails))
	}

	var b strings.Builder
	sep := strings.Repeat("=", 78)
	dash := strings.Repeat("-", 78)
	fmt.Fprintf(&b, "%s\n", sep)
	fmt.Fprintf(&b, "PSK (%d bytes): %s\n", ev.Length, ev.PSK)
	fmt.Fprintf(&b, "筛查结论: %s | 综合质量评分: %.2f / 100\n", status, ev.Score)
	fmt.Fprintf(&b, "%s\n", dash)
	fmt.Fprintf(&b, "[1] 字节分布模型 (抗 GFW Ex2/Ex3/Ex4)\n")
	fmt.Fprintf(&b, "    generator=%s\n", genNames[p.Generator])
	fmt.Fprintf(&b, "    g1=%d (%.1f%% 可打印ASCII), g2=%d, g3=%d | bitMin..Max=%d..%d\n", p.G1, m.G1Ratio*100, p.G2, p.G3, p.BitMin, p.BitMax)
	fmt.Fprintf(&b, "[2] 填充与密文交织 (抗滑动窗口局部熵阶跃)\n")
	fmt.Fprintf(&b, "    mixMode=%s | mixRounds=%d | mixStride=%d | mixOffsetBase=%d\n", mixNames[p.MixMode], p.MixRounds, p.MixStride, p.MixOffsetBase)
	fmt.Fprintf(&b, "[3] 流式分片调度与吞吐性能\n")
	fmt.Fprintf(&b, "    chunkPolicy=%s | chunkMax=%d B\n", chunkNames[p.ChunkPolicy], p.ChunkMax)
	fmt.Fprintf(&b, "    chunkInitial=%d B | firstRecordCap=%d B | chunkStep=%d B | chunkJitter=±%d B | idleReset=%ds\n",
		p.ChunkInitial, p.FirstRecordCap, p.ChunkStep, p.ChunkJitter, p.IdleResetSec)
	fmt.Fprintf(&b, "[4] 写目标包长对齐与平滑\n")
	fmt.Fprintf(&b, "    writePolicy=%s | writeFirst=%d | writeSeq[0]=%d B\n", writeNames[p.WritePolicy], p.WriteFirst, p.WriteSeq[0])
	fmt.Fprintf(&b, "    writeJitter=±%d B | writeJitterPct=%d%%\n", p.WriteJitter, p.WriteJitterPct)
	fmt.Fprintf(&b, "[5] 填充与带宽放大控制\n")
	fmt.Fprintf(&b, "    padMin..Max=%d..%d B | padCount=%d | padInterval=%d | smallLimit=%d B\n",
		p.PadMin, p.PadMax, p.PadCount, p.PadInterval, p.SmallLimit)
	fmt.Fprintf(&b, "[6] 首包 Salt 隐蔽与记录明文前缀\n")
	fmt.Fprintf(&b, "    saltBlockLen=%d B (saltPrefix=%d B) | mixRoundsHS=%d | mixStrideHS=%d\n",
		p.SaltBlockLen, m.SaltPrefixLen, p.MixRoundsHandshake, p.MixStrideHandshake)
	fmt.Fprintf(&b, "    prefixMin..Max=%d..%d B (seq0 prefix=%d B)\n", p.PrefixMinRecord, p.PrefixMaxRecord, m.Prefix0Len)
	fmt.Fprintf(&b, "[7] 真实首包线格式仿真 (24B CONNECT 请求) & 稳态开销\n")
	fmt.Fprintf(&b, "    首包总长=%d B (单MSS安全<=1380B) | 整形字节占比=%.1f%% | 静态暴露字节=%d B\n",
		m.FirstPktLen, m.ShapingRatio*100, m.StaticExposedBytes)
	fmt.Fprintf(&b, "    首包可打印ASCII占比=%.1f%% (Ex3>50%%) | 平均Popcount=%.3f | 熵=%.3f bit/B | 最长ASCII串=%.1f B\n",
		m.PrintableRatio*100, m.AvgPopcount, m.ShannonEntropy, m.AvgMaxASCIIRun)
	fmt.Fprintf(&b, "    大流稳态封装开销≈%.2f%%\n", m.SteadyOverheadPct)
	if len(ev.Fails) > 0 {
		fmt.Fprintf(&b, "%s\n未达标项:\n", dash)
		for _, f := range ev.Fails {
			fmt.Fprintf(&b, "  - %s\n", f)
		}
	}
	fmt.Fprintf(&b, "%s", sep)
	return b.String()
}
