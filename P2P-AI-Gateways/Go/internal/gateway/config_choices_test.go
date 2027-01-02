// config_choices_test.go: every value the config wizard offers must be one the gateway takes (config_choices.go), and no
// secret may ever have a list. Also pins the page's side: the pickers, the tick boxes and the short "Common" view.
package gateway

import (
	"regexp"
	"strings"
	"testing"
)

// Each offered value passes the wizard's type and range check and the gateway's own parse. A rule that needs a second
// setting ("needs REPUTATION") is fine: the person sees it at "Check settings"; a complaint about the value itself is not.
func TestConfigChoicesPass(t *testing.T) {
	needsOther := regexp.MustCompile(`(?i)\bneeds?\b|\brequires?\b|must be set|set with|together|\bonly (used )?with\b|disabled|at least|must differ|at most|without|is not true`)
	try := func(key, value string) {
		s, known := configSchemaByKey[key]
		if !known {
			t.Fatalf("a choice names the unknown setting %s", key)
		}
		if s.Type == "secret" {
			t.Fatalf("SECURITY: the secret %s has a ready-made value", key)
		}
		if msg := checkSetting(s, value); msg != "" {
			t.Errorf("GATEWAY_%s=%s: %s", key, value, msg)
		}
		out, e := validateProposedConfig(Map{"env": map[string]any{
			"GATEWAY_ADMIN_KEY": strings.Repeat("k", 32), "GATEWAY_" + key: value}}, nil)
		if e != nil {
			t.Errorf("GATEWAY_%s=%s: %v", key, value, e)
		} else if out["valid"] != true && !needsOther.MatchString(out["error"].(string)) {
			t.Errorf("GATEWAY_%s=%s: %v", key, value, out["error"])
		} else if out["valid"] != true {
			t.Logf("GATEWAY_%s=%s: %v", key, value, out["error"])
		}
	}
	for k, l := range configChoices {
		seen := map[string]bool{}
		for _, c := range l {
			if seen[c.Value] || c.Value == "" {
				t.Errorf("GATEWAY_%s offers %q twice or empty", k, c.Value)
			}
			seen[c.Value] = true
			try(k, c.Value)
		}
	}
	for k, l := range configWords {
		all := []string{}
		for _, c := range l {
			all = append(all, c.Value)
		}
		try(k, strings.Join(all, ","))
	}
	// Names in the hand-written tables must be settings, or their list is never shown.
	for k := range configFixed {
		if len(configChoices[k]) == 0 {
			t.Errorf("configFixed[%s] is not used", k)
		}
	}
	for k := range configPaths {
		if len(configChoices[k]) == 0 {
			t.Errorf("configPaths[%s] is not used", k)
		}
	}
	for k, kind := range configLive {
		if s, known := configSchemaByKey[k]; !known || s.Type == "secret" || (kind != "models" && kind != "peers" && kind != "projects") {
			t.Errorf("configLive[%s]=%s", k, kind)
		}
	}
	for _, k := range configCommon {
		if _, known := configSchemaByKey[k]; !known {
			t.Errorf("configCommon names the unknown setting %s", k)
		}
	}
}

// Every number and every file or folder setting has a list, so a new one cannot come without.
func TestConfigChoicesCover(t *testing.T) {
	for _, s := range configSchema {
		path := strings.HasSuffix(s.Key, "_FILE") || strings.HasSuffix(s.Key, "_DIR") || s.Key == "TLS_CERT" || s.Key == "TLS_KEY"
		if (s.Type == "integer" || s.Type == "number" || (s.Type == "string" && path)) && len(configChoices[s.Key]) == 0 {
			t.Errorf("GATEWAY_%s has no list: add it to configPaths or configFixed in config_choices.go", s.Key)
		}
	}
}

// A person who fills in every setting can still have them checked: the limit must not be below the number of settings.
func TestProposedSettingsLimit(t *testing.T) {
	if maxProposedSettings < len(configSchema) {
		t.Fatalf("maxProposedSettings %d is below the %d settings of the schema", maxProposedSettings, len(configSchema))
	}
	env := map[string]any{"GATEWAY_ADMIN_KEY": strings.Repeat("k", 32)}
	for _, s := range configSchema {
		if s.Type != "secret" && s.Default != "" {
			env["GATEWAY_"+s.Key] = s.Default
		}
	}
	t.Logf("%d of %d settings have a default", len(env)-1, len(configSchema))
	out, e := validateProposedConfig(Map{"env": env}, nil)
	if e != nil || out["valid"] != true {
		t.Fatalf("all %d defaults: %v %v", len(env), out, e)
	}
	for i := 0; i <= maxProposedSettings; i++ { // SECURITY: more than that is still refused (CWE-770)
		env["GATEWAY_X"+strings.Repeat("Y", i%60)+string(rune('A'+i%26))+strings.Repeat("Z", i/60)] = "1"
	}
	if _, e := validateProposedConfig(Map{"env": env}, nil); e == nil {
		t.Fatal("too many settings were accepted")
	}
}

// The schema route carries the lists for an admin, and the page uses them.
func TestAdminPagePickers(t *testing.T) {
	e := setup(t, nil)
	r := e.call("GET", "/v1/admin/config/schema", adminKey, nil)
	eq(t, r.status, 200, "schema")
	for _, want := range []string{"choices", "words", "live", "common"} {
		if r.json[want] == nil {
			t.Fatalf("the schema answer lacks %s", want)
		}
	}
	page, js := e.call("GET", "/admin", "", nil).text, e.call("GET", "/admin/app.js", "", nil).text
	for _, want := range []string{`id="cfgfind"`, `id="cfgshow"`, `id="cfgcount"`} {
		if !strings.Contains(page, want) {
			t.Fatalf("admin page lacks %s", want)
		}
	}
	// Each field that took a typed name has a picker.
	for _, want := range []string{`picker($("exmodel")`, `picker($("exctx")`, `picker($("kname")`, `picker($("kcap")`, `picker($("dkey")`, `picker($("ftlabel")`} {
		if !strings.Contains(js, want) {
			t.Fatalf("admin.js lacks %s", want)
		}
	}
}
