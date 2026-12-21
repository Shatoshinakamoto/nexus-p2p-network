package node

// RAM readings for resource admission (NODE-SPEC section 8.2, vectors "meminfo") and the free-memory total used by
// the LOAD_MODEL fit check (section 4).
//
// Inputs: /proc/meminfo text (Linux), `vm_stat` output (macOS), GlobalMemoryStatusEx (Windows, sys_windows.go). All
// of it is local, but it is parsed strictly anyway.
// Security: strict line grammar and a 2^53 bound (CWE-20, CWE-190), so odd input can't produce a huge or negative
// reading that would switch the memory check off or on by mistake. Unknown readings (-1) skip the memory check
// instead of blocking all work; the CPU, GPU and temperature limits still apply.

import "strings"

// memLimit: values at or above 2^53 are refused, so every language gets the same exact integers.
const memLimit = int64(1) << 53

// memDigits parses 1..maxLen ASCII digits (no sign, spaces or exponent); ok is false otherwise.
func memDigits(s string, maxLen int) (int64, bool) {
	if len(s) < 1 || len(s) > maxLen {
		return 0, false
	}
	var n int64
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return 0, false
		}
		n = n*10 + int64(s[i]-'0') // at most 15 digits: no overflow
	}
	return n, true
}

// ParseMeminfo reads MemTotal and MemAvailable (first occurrence, "<Name>: <digits> kB") from /proc/meminfo text.
// Either value is -1 when missing or malformed.
func ParseMeminfo(text string) (total, available int64) {
	found := map[string]int64{}
	for _, line := range strings.Split(text, "\n") {
		f := strings.Fields(line)
		if len(f) == 0 || (f[0] != "MemTotal:" && f[0] != "MemAvailable:") {
			continue
		}
		if _, seen := found[f[0]]; seen {
			continue
		}
		v := int64(-1)
		if len(f) == 3 && f[2] == "kB" {
			// SECURITY: n has at most 15 digits, so n*1024 < 2^63 and the 2^53 bound below is exact.
			if n, ok := memDigits(f[1], 15); ok && n*1024 < memLimit {
				v = n * 1024
			}
		}
		found[f[0]] = v
	}
	total, available = -1, -1
	if v, ok := found["MemTotal:"]; ok {
		total = v
	}
	if v, ok := found["MemAvailable:"]; ok {
		available = v
	}
	return total, available
}

// ParseVMStat returns (Pages free + Pages inactive + Pages speculative) x page size from macOS `vm_stat` output, or -1.
func ParseVMStat(text string) int64 {
	lines := strings.Split(text, "\n")
	head := lines[0]
	i := strings.Index(head, "(page size of ")
	if i < 0 {
		return -1
	}
	rest := head[i+len("(page size of "):]
	j := strings.Index(rest, " bytes)")
	if j <= 0 {
		return -1
	}
	page, ok := memDigits(rest[:j], 7)
	if !ok || page < 1 || page > 1048576 {
		return -1
	}
	want := map[string]int64{"Pages free": -1, "Pages inactive": -1, "Pages speculative": -1}
	for _, line := range lines[1:] {
		k := strings.Index(line, ":")
		if k < 0 {
			continue
		}
		name := strings.TrimSpace(line[:k])
		val := strings.TrimSpace(line[k+1:])
		if v, wanted := want[name]; !wanted || v >= 0 {
			continue // not a page line we need, or a later duplicate
		}
		val = strings.TrimSuffix(val, ".")
		n, ok := memDigits(val, 15)
		if !ok {
			return -1
		}
		want[name] = n
	}
	var sum int64
	for _, v := range want {
		if v < 0 {
			return -1
		}
		sum += v
	}
	// SECURITY: compare before multiplying; sum*page could overflow int64 (CWE-190). sum*page < 2^53 exactly when
	// sum <= (2^53-1)/page.
	if sum > (memLimit-1)/page {
		return -1
	}
	return sum * page
}

// RAMReading turns (total, available) bytes into (ram_util_pct, available); (0, -1) when unknown.
// Available is clamped to total.
func RAMReading(total, available int64) (float64, int64) {
	if total <= 0 || available < 0 {
		return 0, -1
	}
	a := min(available, total)
	return 100 * float64(total-a) / float64(total), a
}

// memFreeBytes is available RAM, capped at ramCap (the RAM the node reports) when ramCap > 0, plus the live free VRAM
// of cuda/rocm GPUs (NODE-SPEC section 4); -1 when RAM is unknown. Static VRAM values (Apple unified memory, Windows
// WMI) are not live readings, so they are not counted.
func memFreeBytes(available, ramCap int64, live []GPU) int64 {
	if available < 0 {
		return -1
	}
	if ramCap > 0 {
		available = min(available, ramCap)
	}
	var vram int64
	for _, g := range live {
		if (g.Backend == "cuda" || g.Backend == "rocm") && g.FreeGB > 0 {
			vram += int64(g.FreeGB * (1 << 30))
		}
	}
	return available + vram
}

// AvailableRAM is this host's available RAM in bytes, or -1 when unknown (macOS needs the detected total, so it
// reports -1 here). Used by the benchmark provider's fit check (internal/benchprov, NBS-17).
func AvailableRAM() int64 {
	_, a := ramStatus(0)
	return a
}
