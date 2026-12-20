package node

// Vendor-neutral GPU detection helpers (NODE-SPEC section 8): NVIDIA (nvidia-smi), AMD (rocm-smi),
// Windows WMI fallback (any vendor), Apple Silicon. Parsers are pure functions so they can be tested with
// mocked tool output. SECURITY: parsers treat tool output as untrusted (CWE-20) and skip malformed rows.

import (
	"math"
	"strconv"
	"strings"
)

// VendorFromText classifies a vendor string: nvidia|amd|intel|apple|other.
func VendorFromText(s string) string {
	t := strings.ToLower(s)
	switch {
	case strings.Contains(t, "nvidia"):
		return "nvidia"
	case strings.Contains(t, "amd"), strings.Contains(t, "advanced micro"), strings.Contains(t, "radeon"), strings.Contains(t, "ati "):
		return "amd"
	case strings.Contains(t, "intel"):
		return "intel"
	case strings.Contains(t, "apple"):
		return "apple"
	}
	return "other"
}

// DefaultBackend is the compute runtime implied by a vendor (cuda|rocm|metal|vulkan).
func DefaultBackend(vendor string) string {
	switch vendor {
	case "nvidia":
		return "cuda"
	case "amd":
		return "rocm"
	case "apple":
		return "metal"
	}
	return "vulkan"
}

// ParseRocmSmi parses `rocm-smi --showproductname --showmeminfo vram --showuse --showtemp --csv` (header-driven).
func ParseRocmSmi(text string) []GPU {
	gpus := []GPU{}
	var lines []string
	for _, l := range strings.Split(text, "\n") {
		if strings.TrimSpace(l) != "" {
			lines = append(lines, strings.TrimSpace(l))
		}
	}
	if len(lines) < 2 {
		return gpus
	}
	head := strings.Split(lines[0], ",")
	col := func(sub string) int {
		for i, h := range head {
			if strings.Contains(strings.ToLower(strings.TrimSpace(h)), sub) {
				return i
			}
		}
		return -1
	}
	cn, ct, cu, cuse, ctemp := col("card series"), col("vram total memory"), col("vram total used"), col("gpu use"), col("temperature")
	if ct < 0 {
		return gpus
	}
	get := func(p []string, i int) (float64, bool) {
		if i < 0 {
			return 0, true
		}
		if i >= len(p) {
			return 0, false
		}
		v, err := strconv.ParseFloat(strings.TrimSpace(p[i]), 64)
		return v, err == nil && !math.IsNaN(v)
	}
	for _, line := range lines[1:] {
		p := strings.Split(line, ",")
		total, ok1 := get(p, ct)
		used, ok2 := get(p, cu)
		use, ok3 := get(p, cuse)
		temp, ok4 := get(p, ctemp)
		if !ok1 || !ok2 || !ok3 || !ok4 || ct >= len(p) {
			continue
		}
		name := "AMD GPU"
		if cn >= 0 && cn < len(p) {
			name = strings.TrimSpace(p[cn])
		}
		tg, ug := total/(1<<30), used/(1<<30)
		gpus = append(gpus, GPU{Index: len(gpus), Vendor: "amd", Model: name, VRAMGB: tg, FreeGB: math.Max(0, tg-ug),
			UtilPct: use, TempC: temp, Backend: "rocm"})
	}
	return gpus
}

// wmiMaxPlausibleVRAMGB bounds a VRAM figure from an OS source so a corrupt or hostile registry value cannot
// inflate a device's reported memory (CWE-20, CWE-400). No shipping GPU is near this; the config override has no cap.
const wmiMaxPlausibleVRAMGB = 2048.0

// WMIArgs is the fixed PowerShell argv for the Windows video-controller fallback.
//
// The present adapters and their names still come from Win32_VideoController (so the device list never gains a
// phantom/ghost entry). For each one we additionally look up the true 64-bit VRAM in the registry value
// HardwareInformation.qwMemorySize, because WMI's own AdapterRAM is a 32-bit DWORD capped at ~4 GiB and so reports
// every card >4 GB as 4 GB (e.g. an RX 7900 XT 20 GB and an RX 580 8 GB both became "4 GB").
//
// The controller is mapped to its driver class key the canonical way: the Enum key
// HKLM\SYSTEM\CurrentControlSet\Enum\<PNPDeviceID> has a `Driver` value of the form "{class-guid}\\000N", and the
// qwMemorySize lives under HKLM\SYSTEM\CurrentControlSet\Control\Class\<that Driver value>. (A PNPDeviceID-prefix
// match against MatchingDeviceId does NOT work: the ID splices SUBSYS into the middle, e.g.
// PCI\VEN_1002&DEV_6FDF&SUBSYS_...&REV_EF vs MatchingDeviceId PCI\VEN_1002&DEV_6FDF&REV_EF — verified on the PC,
// where the prefix method read the 7900 XT but fell back to 4 GB for the RX 580.) The command is read-only, has a
// fixed argv (no interpolation of any untrusted value, CWE-78) and runs under runTool's 5 s timeout (CWE-400).
// qwMemorySize is emitted as a 5th field; 0 when the key is absent (older drivers) or unreadable, which makes
// ParseWMI fall back to AdapterRAM unchanged.
//
// This Enum->Driver->Class mapping is PC-verified (reads both the RX 7900 XT 20 GB and the RX 580 8 GB). On any
// failure the command errors, runTool returns "", and detection falls back exactly as a WMI failure does today —
// never worse. See docs/files/node-hardware-claims.md.
var WMIArgs = []string{"-NoProfile", "-NonInteractive", "-Command",
	"Get-CimInstance Win32_VideoController | ForEach-Object { $c=$_; $qw=0;" +
		"if ($c.PNPDeviceID) {" +
		"$drv=(Get-ItemProperty -Path ('HKLM:\\SYSTEM\\CurrentControlSet\\Enum\\'+$c.PNPDeviceID) -Name Driver -ErrorAction SilentlyContinue).Driver;" +
		"if ($drv) {" +
		"$m=(Get-ItemProperty -Path ('HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Class\\'+$drv) -Name 'HardwareInformation.qwMemorySize' -ErrorAction SilentlyContinue).'HardwareInformation.qwMemorySize';" +
		"if ($m) { $qw=$m } } }" +
		"'{0}|{1}|{2}|{3}|{4}' -f $c.Name,$c.AdapterRAM,$c.AdapterCompatibility,$c.DriverVersion,$qw }"}

// ParseWMI parses 'name|adapter_ram_bytes|vendor|driver[|qw_memory_bytes]'. The optional 5th field is the true
// 64-bit VRAM from the registry (HardwareInformation.qwMemorySize); when present and positive it is preferred
// over WMI's 32-bit AdapterRAM, which caps at ~4 GiB. A 4-field line (no registry value) behaves as before.
// The config hardware override still beats both. Any VRAM figure is bounded to wmiMaxPlausibleVRAMGB (CWE-20).
func ParseWMI(text string) []GPU {
	gpus := []GPU{}
	for _, line := range strings.Split(text, "\n") {
		p := strings.Split(strings.TrimSpace(line), "|")
		if len(p) < 4 || strings.TrimSpace(p[0]) == "" {
			continue
		}
		n := strings.ToLower(p[0])
		if strings.Contains(n, "basic display") || strings.Contains(n, "remote display") || strings.Contains(n, "virtual") {
			continue
		}
		ram, _ := strconv.ParseFloat(strings.TrimSpace(p[1]), 64)
		// SECURITY: prefer the 64-bit registry size over the 4 GiB-capped AdapterRAM; fall back when it is
		// absent/0 so older drivers behave exactly as before (CWE-20, accuracy).
		if len(p) >= 5 {
			if qw, err := strconv.ParseFloat(strings.TrimSpace(p[4]), 64); err == nil && qw > 0 {
				ram = qw
			}
		}
		gb := ram / (1 << 30)
		if gb > wmiMaxPlausibleVRAMGB { // bound a corrupt OS value (CWE-20, CWE-400)
			gb = wmiMaxPlausibleVRAMGB
		}
		gpus = append(gpus, GPU{Index: len(gpus), Vendor: VendorFromText(p[2] + " " + p[0]), Model: strings.TrimSpace(p[0]),
			VRAMGB: gb, FreeGB: gb, Backend: "directml", Driver: strings.TrimSpace(p[3])})
	}
	return gpus
}

// AppleGPU reports Apple Silicon unified memory (~75% of RAM is GPU-addressable; an estimate).
func AppleGPU(goos, goarch string, ramGB float64) []GPU {
	if goos != "darwin" || goarch != "arm64" {
		return []GPU{}
	}
	v := math.Round(ramGB*0.75*100) / 100
	return []GPU{{Index: 0, Vendor: "apple", Model: "Apple Silicon GPU", VRAMGB: v, FreeGB: v, Backend: "metal"}}
}
