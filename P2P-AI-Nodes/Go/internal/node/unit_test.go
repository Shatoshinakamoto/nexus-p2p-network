package node

// Unit tests driven by the shared cross-language vectors (../../../spec/vectors.json).

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"
)

type vectors struct {
	PeerID struct {
		SeedHex, PublicKeyHex, PeerID string
	} `json:"peer_id"`
	Auth struct {
		ClientNonceHex string `json:"client_nonce_hex"`
		ServerNonceHex string `json:"server_nonce_hex"`
		GatewayID      string `json:"gateway_id"`
		SignedBytesHex string `json:"signed_bytes_hex"`
		SignatureHex   string `json:"signature_hex"`
	} `json:"auth"`
	Envelope struct {
		GatewayPublicKeyHex string `json:"gateway_public_key_hex"`
		PayloadB64          string `json:"payload_b64"`
		SignatureHex        string `json:"signature_hex"`
		GatewayID           string `json:"gateway_id"`
		NonceHex            string `json:"nonce_hex"`
		SignedBytesHex      string `json:"signed_bytes_hex"`
	} `json:"envelope"`
	Policy []struct {
		Name    string   `json:"name"`
		Policy  Policy   `json:"policy"`
		Request PRequest `json:"request"`
		State   PState   `json:"state"`
		Expect  string   `json:"expect"`
	} `json:"policy"`
	DefaultCatalog []CatalogModel `json:"default_catalog"`
	Select         []struct {
		Name     string `json:"name"`
		Hardware struct {
			CPUCores int     `json:"cpu_cores"`
			RAMGB    float64 `json:"ram_gb"`
			GPUs     []struct {
				VRAMGB float64 `json:"vram_gb"`
			} `json:"gpus"`
		} `json:"hardware"`
		MaxModels int      `json:"max_models"`
		Expect    []string `json:"expect"`
	} `json:"select"`
	Compression struct {
		GzipB64     string `json:"gzip_b64"`
		PlainUTF8   string `json:"plain_utf8"`
		PlainSHA256 string `json:"plain_sha256"`
		BombB64     string `json:"bomb_gzip_b64"`
		BombLimit   int    `json:"bomb_limit"`
	} `json:"compression"`
	EnvelopeCases struct {
		GatewayPublicKeyHex string                     `json:"gateway_public_key_hex"`
		GatewayID           string                     `json:"gateway_id"`
		Now                 int64                      `json:"now"`
		Base                map[string]json.RawMessage `json:"base"`
		Cases               []struct {
			Name   string                     `json:"name"`
			Set    map[string]json.RawMessage `json:"set"`
			Remove []string                   `json:"remove"`
			First  map[string]json.RawMessage `json:"first"`
			Expect string                     `json:"expect"`
		} `json:"cases"`
	} `json:"envelope_cases"`
}

func loadVectors(t *testing.T) vectors {
	t.Helper()
	b, err := os.ReadFile("../../../spec/vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var v vectors
	if err := json.Unmarshal(b, &v); err != nil {
		t.Fatal(err)
	}
	return v
}

func TestPeerIDAndAuthVectors(t *testing.T) {
	v := loadVectors(t)
	// vectors use snake_case keys not matched by the struct above for peer_id; decode explicitly.
	var raw map[string]map[string]any
	b, _ := os.ReadFile("../../../spec/vectors.json")
	_ = json.Unmarshal(b, &raw)
	seed, _ := hex.DecodeString(raw["peer_id"]["seed_hex"].(string))
	id, err := NewIdentity(seed)
	if err != nil {
		t.Fatal(err)
	}
	if hex.EncodeToString(id.Pub) != raw["peer_id"]["public_key_hex"] || id.PeerID != raw["peer_id"]["peer_id"] {
		t.Fatal("peer id mismatch")
	}
	cn, _ := hex.DecodeString(v.Auth.ClientNonceHex)
	sn, _ := hex.DecodeString(v.Auth.ServerNonceHex)
	sb := AuthBytes(cn, sn, v.Auth.GatewayID)
	if hex.EncodeToString(sb) != v.Auth.SignedBytesHex || hex.EncodeToString(id.Sign(sb)) != v.Auth.SignatureHex {
		t.Fatal("auth vector mismatch")
	}
}

func TestEnvelopeVector(t *testing.T) {
	v := loadVectors(t).Envelope
	pub, _ := hex.DecodeString(v.GatewayPublicKeyHex)
	mk := func() Envelope {
		return Envelope{PayloadB64: v.PayloadB64, SignatureHex: v.SignatureHex, GatewayID: v.GatewayID, IssuedAtUnix: 1000, ExpiresAtUnix: 1100, NonceHex: v.NonceHex}
	}
	nonce, _ := hex.DecodeString(v.NonceHex)
	payload, _ := base64.StdEncoding.DecodeString(v.PayloadB64)
	if hex.EncodeToString(EnvelopeBytes(v.GatewayID, 1000, 1100, nonce, payload)) != v.SignedBytesHex {
		t.Fatal("signed bytes mismatch")
	}
	ver := NewEnvelopeVerifier("gw-1", pub)
	e := mk()
	cmd, err := ver.Verify(&e, 1010)
	if err != nil || cmd["type"] != "health_check" {
		t.Fatalf("verify: %v %v", cmd, err)
	}
	if _, err := ver.Verify(&e, 1010); err == nil || err.Error() != "replay" {
		t.Fatalf("want replay got %v", err)
	}
	code := func(mod func(*Envelope), now int64, gid string) string {
		e := mk()
		mod(&e)
		_, err := NewEnvelopeVerifier(gid, pub).Verify(&e, now)
		if err == nil {
			return "none"
		}
		return err.Error()
	}
	cases := []struct {
		mod  func(*Envelope)
		now  int64
		gid  string
		want string
	}{
		{func(*Envelope) {}, 1010, "other", "untrusted_gateway"},
		{func(*Envelope) {}, 1100, "gw-1", "expired"},
		{func(*Envelope) {}, 900, "gw-1", "from_future"},
		{func(e *Envelope) { e.ExpiresAtUnix = 1500 }, 1010, "gw-1", "ttl_too_long"},
		{func(e *Envelope) { e.SignatureHex = strings.Repeat("00", 64) }, 1010, "gw-1", "bad_signature"},
		{func(e *Envelope) { e.PayloadB64 = "e30=" }, 1010, "gw-1", "bad_signature"},
		{func(e *Envelope) { e.NonceHex = "zz" }, 1010, "gw-1", "invalid_argument"},
	}
	for i, c := range cases {
		if got := code(c.mod, c.now, c.gid); got != c.want {
			t.Errorf("case %d: got %s want %s", i, got, c.want)
		}
	}
}

// TestEnvelopeCases: NODE-SPEC 3.1 parsing, shared with the other four nodes (vectors "envelope_cases"). Values stay
// raw JSON, so each envelope goes through Envelope.UnmarshalJSON as it does on the wire; a decode error counts as
// invalid_argument, as in pollCommands.
func TestEnvelopeCases(t *testing.T) {
	ec := loadVectors(t).EnvelopeCases
	pub, _ := hex.DecodeString(ec.GatewayPublicKeyHex)
	build := func(set map[string]json.RawMessage, remove []string) []byte {
		m := map[string]json.RawMessage{}
		for k, x := range ec.Base {
			m[k] = x
		}
		for k, x := range set {
			m[k] = x
		}
		for _, k := range remove {
			delete(m, k)
		}
		b, _ := json.Marshal(m)
		return b
	}
	verify := func(ver *EnvelopeVerifier, raw []byte) string {
		var e Envelope
		if json.Unmarshal(raw, &e) != nil {
			return "invalid_argument"
		}
		cmd, err := ver.Verify(&e, ec.Now)
		if err != nil {
			return err.Error()
		}
		if cmd["type"] != "health_check" {
			return "wrong command"
		}
		return "ok"
	}
	if len(ec.Cases) < 30 {
		t.Fatalf("only %d envelope cases", len(ec.Cases))
	}
	for _, c := range ec.Cases {
		ver := NewEnvelopeVerifier(ec.GatewayID, pub)
		if c.First != nil {
			if got := verify(ver, build(c.First, nil)); got != "ok" {
				t.Errorf("%s: first envelope got %s", c.Name, got)
				continue
			}
		}
		if got := verify(ver, build(c.Set, c.Remove)); got != c.Expect {
			t.Errorf("%s: got %s, want %s", c.Name, got, c.Expect)
		}
	}
}

// TestEnvelopeFieldsRequired: a SignedEnvelope with a required field missing, null, of the wrong type or under a
// differently cased key is refused as invalid_argument, as in the Python, TypeScript, Rust and C++ nodes (NODE-SPEC
// 3.1: each failure has its own code). Before, Go read a missing signature_hex as "" and answered bad_signature.
func TestEnvelopeFieldsRequired(t *testing.T) {
	v := loadVectors(t).Envelope
	pub, _ := hex.DecodeString(v.GatewayPublicKeyHex)
	valid := func() map[string]any {
		return map[string]any{"payload_b64": v.PayloadB64, "signature_hex": v.SignatureHex, "gateway_id": v.GatewayID,
			"issued_at_unix": 1000, "expires_at_unix": 1100, "nonce_hex": v.NonceHex, "command_id": "c1"}
	}
	verify := func(m map[string]any) (string, error) {
		raw, _ := json.Marshal(m)
		var e Envelope
		if err := json.Unmarshal(raw, &e); err != nil {
			return "", err
		}
		if _, err := NewEnvelopeVerifier("gw-1", pub).Verify(&e, 1010); err != nil {
			return err.Error(), nil
		}
		return "none", nil
	}
	if got, err := verify(valid()); got != "none" || err != nil {
		t.Fatalf("valid envelope: %s %v", got, err)
	}
	m := valid()
	delete(m, "command_id") // optional: it only labels the result
	if got, _ := verify(m); got != "none" {
		t.Fatalf("without command_id: %s", got)
	}
	for _, k := range []string{"payload_b64", "signature_hex", "gateway_id", "issued_at_unix", "expires_at_unix", "nonce_hex"} {
		m := valid()
		delete(m, k)
		if got, _ := verify(m); got != "invalid_argument" {
			t.Errorf("missing %s: got %s", k, got)
		}
		m = valid()
		m[k] = nil
		if got, _ := verify(m); got != "invalid_argument" {
			t.Errorf("null %s: got %s", k, got)
		}
		m = valid()
		m[strings.ToUpper(k)] = m[k] // encoding/json alone would accept this key
		delete(m, k)
		if got, _ := verify(m); got != "invalid_argument" {
			t.Errorf("%s under another case: got %s", k, got)
		}
	}
	for k, bad := range map[string]any{"issued_at_unix": "1000", "expires_at_unix": 1100.5, "signature_hex": 7, "command_id": 1} {
		m := valid()
		m[k] = bad
		if _, err := verify(m); err == nil {
			t.Errorf("%s=%v: want a decode error (reported as invalid_argument)", k, bad)
		}
	}
	// A present but empty signature is well formed and simply wrong, as in the other nodes.
	m = valid()
	m["signature_hex"] = ""
	if got, _ := verify(m); got != "bad_signature" {
		t.Errorf("empty signature_hex: got %s", got)
	}
	var e Envelope
	if json.Unmarshal([]byte("null"), &e) != nil {
		t.Fatal("null envelope should decode")
	}
	if _, err := NewEnvelopeVerifier("gw-1", pub).Verify(&e, 1010); err == nil || err.Error() != "invalid_argument" {
		t.Errorf("null envelope: got %v", err)
	}
	if json.Unmarshal([]byte("[1]"), &e) == nil {
		t.Error("an array is not an envelope")
	}
}

func TestPolicyVectors(t *testing.T) {
	for _, c := range loadVectors(t).Policy {
		if got := Authorize(c.Policy, c.Request, c.State); got != c.Expect {
			t.Errorf("%s: got %s want %s", c.Name, got, c.Expect)
		}
	}
}

func TestCatalogAndSelectVectors(t *testing.T) {
	v := loadVectors(t)
	if !reflect.DeepEqual(v.DefaultCatalog, DefaultCatalog) {
		t.Fatal("default catalog differs from vectors")
	}
	for _, c := range v.Select {
		hw := Hardware{CPUCores: c.Hardware.CPUCores, RAMGB: c.Hardware.RAMGB}
		for _, g := range c.Hardware.GPUs {
			hw.GPUs = append(hw.GPUs, GPU{VRAMGB: g.VRAMGB})
		}
		if got := SelectModels(hw, DefaultCatalog, c.MaxModels); !reflect.DeepEqual(got, c.Expect) {
			t.Errorf("%s: got %v want %v", c.Name, got, c.Expect)
		}
	}
}

func TestCompressionVectors(t *testing.T) {
	c := loadVectors(t).Compression
	out, err := DecompressB64(c.GzipB64, 1<<20)
	if err != nil || string(out) != c.PlainUTF8 || SHA256Hex(out) != c.PlainSHA256 {
		t.Fatal("gzip vector mismatch")
	}
	if rt, _ := DecompressB64(CompressB64([]byte("abc")), 10); string(rt) != "abc" {
		t.Fatal("roundtrip")
	}
	for _, s := range []string{c.BombB64} {
		if _, err := DecompressB64(s, c.BombLimit); err == nil {
			t.Fatal("bomb accepted")
		}
	}
	if _, err := DecompressB64("!!!", 10); err == nil {
		t.Fatal("bad b64 accepted")
	}
	if _, err := DecompressB64("bm90Z3ppcA==", 10); err == nil {
		t.Fatal("non-gzip accepted")
	}
}

func TestPreparePrompt(t *testing.T) {
	f := map[string]any{"name": "a.txt", "gzip_b64": CompressB64([]byte("filedata")), "sha256": SHA256Hex([]byte("filedata"))}
	out, err := PreparePrompt(map[string]any{"prompt": "hi", "files": []any{f}}, 1000, 500)
	if err != nil || !strings.Contains(out, "filedata") || !strings.HasPrefix(out, "hi") {
		t.Fatalf("%q %v", out, err)
	}
	f["sha256"] = strings.Repeat("0", 64)
	if _, err := PreparePrompt(map[string]any{"prompt": "hi", "files": []any{f}}, 1000, 500); err == nil {
		t.Fatal("hash mismatch accepted")
	}
	if _, err := PreparePrompt(map[string]any{"prompt": strings.Repeat("x", 600)}, 1000, 500); err == nil {
		t.Fatal("oversize accepted")
	}
	if _, err := PreparePrompt(map[string]any{"prompt": "  "}, 1000, 500); err == nil {
		t.Fatal("empty accepted")
	}
}

func TestRateLimiter(t *testing.T) {
	now := 0.0
	r := NewRateLimiter(2, func() float64 { return now })
	if !r.Allow() || !r.Allow() || r.Allow() {
		t.Fatal("burst")
	}
	now = 30
	if !r.Allow() {
		t.Fatal("refill")
	}
}

func TestConfigValidation(t *testing.T) {
	good := `{"node_name":"n","gateway_url":"http://x","gateway_id":"g","gateway_public_key_hex":"` + strings.Repeat("a", 64) + `"}`
	c, err := ParseConfig([]byte(good))
	if err != nil || c.MaxLoadedModels != 2 || c.TLS.PinSHA256 != "" {
		t.Fatalf("good config: %v", err)
	}
	for _, bad := range []string{`{}`, `not json`, strings.Replace(good, "http://x", "ftp://x", 1), strings.Replace(good, strings.Repeat("a", 64), "zz", 1),
		strings.Replace(good, "}", `,"mode":"X"}`, 1), strings.Replace(good, "}", `,"rate_limit_per_min":0}`, 1)} {
		if _, err := ParseConfig([]byte(bad)); err == nil {
			t.Errorf("accepted bad config %s", bad)
		}
	}
}

func TestParseNvidiaSmi(t *testing.T) {
	g := ParseNvidiaSmi("NVIDIA RTX 4090, 24564, 20000, 12, 45\ngarbage\n")
	if len(g) != 1 || int(g[0].VRAMGB+0.5) != 24 || g[0].TempC != 45 {
		t.Fatalf("%+v", g)
	}
}

const rocmFixture = "device,Card Series,Card Model,Card Vendor,VRAM Total Memory (B),VRAM Total Used Memory (B),GPU use (%),Temperature (Sensor edge) (C)\ncard0,Radeon RX 7900 XTX,0x744c,Advanced Micro Devices,25753026560,1073741824,7,41\ngarbage,x\n"
const wmiFixture = "AMD Radeon RX 6800|4293918720|Advanced Micro Devices, Inc.|31.0.1\nMicrosoft Basic Display Adapter|0|Microsoft|10\n"

func TestParseRocmSmiMocked(t *testing.T) {
	g := ParseRocmSmi(rocmFixture)
	if len(g) != 1 || g[0].Vendor != "amd" || g[0].Backend != "rocm" || int(g[0].VRAMGB+0.5) != 24 || int(g[0].FreeGB+0.5) != 23 ||
		g[0].UtilPct != 7 || g[0].TempC != 41 || g[0].Model != "Radeon RX 7900 XTX" {
		t.Fatalf("%+v", g)
	}
	if len(ParseRocmSmi("")) != 0 || len(ParseRocmSmi("a,b\n1,2\n")) != 0 {
		t.Fatal("malformed rocm output must yield no GPUs")
	}
}

func TestParseWMIAndVendorNeutral(t *testing.T) {
	g := ParseWMI(wmiFixture)
	if len(g) != 1 || g[0].Vendor != "amd" || g[0].Backend != "directml" || g[0].Driver != "31.0.1" {
		t.Fatalf("%+v", g)
	}
	for in, want := range map[string]string{"NVIDIA RTX": "nvidia", "Radeon RX": "amd", "Intel Arc": "intel", "Apple M2": "apple", "x": "other"} {
		if VendorFromText(in) != want {
			t.Fatal(in)
		}
	}
	if DefaultBackend("amd") != "rocm" || DefaultBackend("intel") != "vulkan" {
		t.Fatal("backend")
	}
	if a := AppleGPU("darwin", "arm64", 16); len(a) != 1 || a[0].Backend != "metal" || a[0].VRAMGB != 12 || len(AppleGPU("linux", "amd64", 16)) != 0 {
		t.Fatal("apple")
	}
}

// TestParseWMIRegistryVRAM covers the Windows VRAM fix: the optional 5th field (registry
// HardwareInformation.qwMemorySize, 64-bit) is preferred over WMI's 4 GiB-capped AdapterRAM. The PC case was an
// RX 7900 XT (20 GB) and an RX 580 (8 GB) both reporting AdapterRAM 4 GiB; with the registry size they read true.
func TestParseWMIRegistryVRAM(t *testing.T) {
	const cap32 = "4293918720"                                                                           // ~4 GiB: the AdapterRAM DWORD ceiling both cards hit
	fixture := "AMD Radeon RX 7900 XT|" + cap32 + "|Advanced Micro Devices, Inc.|31.0.1|21474836480\n" + // 20 GiB
		"AMD Radeon RX 580|" + cap32 + "|Advanced Micro Devices, Inc.|31.0.1|8589934592\n" + // 8 GiB
		"Intel UHD Graphics|1073741824|Intel|30.0|0\n" // no registry value (qw=0) -> AdapterRAM (1 GiB) used
	g := ParseWMI(fixture)
	if len(g) != 3 {
		t.Fatalf("want 3 GPUs, got %d: %+v", len(g), g)
	}
	if g[0].VRAMGB != 20 || g[1].VRAMGB != 8 {
		t.Fatalf("registry VRAM not preferred over the 4 GiB AdapterRAM cap: %+v", g[:2])
	}
	if g[2].VRAMGB != 1 { // qw=0 falls back to AdapterRAM, unchanged behaviour
		t.Fatalf("qw=0 should fall back to AdapterRAM (1 GiB), got %v", g[2].VRAMGB)
	}
	// A corrupt/hostile registry value is bounded (CWE-20): 1<<62 bytes would be ~4.6e9 GB.
	big := ParseWMI("Evil GPU|0|x|1|" + strconv.FormatInt(int64(1)<<62, 10) + "\n")
	if len(big) != 1 || big[0].VRAMGB != wmiMaxPlausibleVRAMGB {
		t.Fatalf("an implausible registry VRAM must be clamped to %v, got %+v", wmiMaxPlausibleVRAMGB, big)
	}
}

// TestMaxTokensVectors: NODE-SPEC 7 output-token cap, spec/vectors.json "max_tokens".
func TestMaxTokensVectors(t *testing.T) {
	b, err := os.ReadFile("../../../spec/vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var raw struct {
		MaxTokens []struct {
			Name    string `json:"name"`
			Options any    `json:"options"`
			Limit   int    `json:"limit"`
			Expect  any    `json:"expect"`
		} `json:"max_tokens"`
	}
	if err := json.Unmarshal(b, &raw); err != nil || len(raw.MaxTokens) == 0 {
		t.Fatal("max_tokens vectors missing", err)
	}
	for _, c := range raw.MaxTokens {
		got, err := OutputTokenLimit(c.Options, c.Limit)
		if c.Expect == "invalid_argument" {
			if !errors.Is(err, ErrOptions) {
				t.Errorf("%s: want invalid_argument, got %d %v", c.Name, got, err)
			}
			continue
		}
		if err != nil || float64(got) != c.Expect.(float64) {
			t.Errorf("%s: got %d %v, want %v", c.Name, got, err, c.Expect)
		}
	}
	if got, err := OutputTokenLimit(nil, 7); err != nil || got != 7 {
		t.Fatal("absent options", got, err)
	}
	for _, bad := range []any{[]any{}, "x", float64(3)} {
		if _, err := OutputTokenLimit(bad, 7); !errors.Is(err, ErrOptions) {
			t.Fatalf("options %v accepted", bad)
		}
	}
}

// TestConfigMaxOutputTokens: config max_output_tokens defaults to 4096 and must be 1..MaxOutputTokensCap.
func TestConfigMaxOutputTokens(t *testing.T) {
	base := `{"node_name":"n","gateway_url":"http://127.0.0.1:1","gateway_id":"g","gateway_public_key_hex":"` + strings.Repeat("0", 64) + `"`
	c, err := ParseConfig([]byte(base + `}`))
	if err != nil || c.MaxOutputTokens != 4096 {
		t.Fatal("default", c.MaxOutputTokens, err)
	}
	if c, err := ParseConfig([]byte(base + `,"max_output_tokens":256}`)); err != nil || c.MaxOutputTokens != 256 {
		t.Fatal("256", err)
	}
	for _, bad := range []string{"0", "-1", "1.5", `"4096"`, "true", "1048577", "[4096]"} {
		if _, err := ParseConfig([]byte(base + `,"max_output_tokens":` + bad + `}`)); err == nil {
			t.Errorf("max_output_tokens %s accepted", bad)
		}
	}
}

// platform_file vectors (NODE-SPEC section 10): every node accepts and refuses the same files.
// Security: oversized and malformed records fail closed at start-up (CWE-20, CWE-770), and a
// valid record is sent as "platform" in capabilities.
func TestPlatformFileVectors(t *testing.T) {
	b, err := os.ReadFile("../../../spec/vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		PlatformFile []struct {
			Name    string `json:"name"`
			Content string `json:"content"`
			OK      bool   `json:"ok"`
		} `json:"platform_file"`
	}
	if err := json.Unmarshal(b, &v); err != nil || len(v.PlatformFile) == 0 {
		t.Fatalf("platform_file vectors missing: %v", err)
	}
	dir := t.TempDir()
	for i, c := range v.PlatformFile {
		p := filepath.Join(dir, fmt.Sprintf("p%d.json", i))
		if err := os.WriteFile(p, []byte(c.Content), 0o600); err != nil {
			t.Fatal(err)
		}
		rec, err := ReadPlatform(p)
		if (err == nil) != c.OK || (c.OK && rec == nil) {
			t.Errorf("%s: ok=%v err=%v", c.Name, c.OK, err)
		}
	}
	if rec, err := ReadPlatform(""); rec != nil || err != nil {
		t.Fatal("empty platform_file must mean no record")
	}
	if _, err := ReadPlatform(filepath.Join(dir, "missing")); err == nil {
		t.Fatal("missing platform_file accepted")
	}
	_, _, n := setup(t)
	if _, ok := n.Capabilities()["platform"]; ok {
		t.Fatal("platform sent without platform_file")
	}
	n.Cfg.PlatformFile = filepath.Join(dir, "p0.json")
	n2, err := NewNode(n.Cfg)
	if err != nil {
		t.Fatal(err)
	}
	plat, ok := n2.Capabilities()["platform"].(map[string]any)
	if !ok || plat["capabilities_version"] != 1.0 {
		t.Fatalf("platform not in capabilities: %v", n2.Capabilities()["platform"])
	}
	n.Cfg.PlatformFile = filepath.Join(dir, "p2.json") // version 2
	if _, err := NewNode(n.Cfg); err == nil {
		t.Fatal("NewNode accepted a bad platform_file")
	}
}
