package main

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestPresetPinsFromFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "preset-pins.json")
	pins, err := readPresetPins(path)
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Dir(path)
	initRoutingFiles(dir)
	presets, _, err := readPresets(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range presets {
		if p.rule("direct:6", pins).Pin {
			t.Fatalf("%s 缺少配置时锁定了出口", p.Key)
		}
	}
	if err := writePresetPins(path, map[string]bool{"ai": false, "youtube": true}); err != nil {
		t.Fatal(err)
	}
	pins, err = readPresetPins(path)
	if err != nil || pins["ai"] || pins["google"] || !pins["youtube"] {
		t.Fatal(pins, err)
	}
	old := presets.byKey("youtube").rule("warp", pins)
	if err := os.WriteFile(path, []byte(`{"google":true}`), 0600); err != nil {
		t.Fatal(err)
	}
	pins, err = readPresetPins(path)
	if err != nil || !old.Pin || presets.byKey("youtube").rule("warp", pins).Pin || !presets.byKey("google").rule("direct:4", pins).Pin {
		t.Fatal(old, pins, err)
	}
	for _, bad := range []string{`{`, `null`, `{"ai":null}`, `{"bad key":true}`, `{"ai":"yes"}`} {
		if err := os.WriteFile(path, []byte(bad), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := readPresetPins(path); err == nil {
			t.Errorf("应拒绝 %s", bad)
		}
	}
}

func TestPinControlsFailover(t *testing.T) {
	var legacy Rule
	if err := json.Unmarshal([]byte(`{"out":"warp","items":["legacy.test"],"label":"AI"}`), &legacy); err != nil {
		t.Fatal(err)
	}
	st := &State{
		Failover:  &Failover{Primary: "warp", Backup: "direct:6"},
		Outbounds: []*Outbound{{Name: "warp"}},
		Rules:     []*Rule{&legacy, {Out: "warp", Items: []string{"fixed.test", "ipv4"}, Pin: true}},
	}
	if delOut(st, "warp") || len(st.Rules) != 2 || len(st.Outbounds) != 1 {
		t.Fatal("误删锁定的出站")
	}
	rules, _ := routeRules(st)
	if legacy.Pin || strings.Count(js(rules), "fixed.test") != 1 || strings.Count(js(rules), "legacy.test") < 2 {
		t.Fatal(js(rules))
	}
	for _, r := range rules {
		s := js(r)
		if strings.Contains(s, "clash_mode") && (strings.Contains(s, "fixed.test") || strings.Contains(s, "invert")) {
			t.Fatal(s)
		}
	}
	st.Outbounds = nil
	rules, _ = routeRules(st)
	if !strings.Contains(js(rules), `"action":"reject","domain_suffix":["fixed.test"]`) {
		t.Fatal(js(rules))
	}
}

func TestExitHistoryChanges(t *testing.T) {
	path := filepath.Join(t.TempDir(), "history.json")
	e := exitEvent{Name: "warp", IP: "203.0.113.5", Region: "US", ASN: "AS13335"}
	for _, event := range []exitEvent{e, e, {Name: e.Name, IP: e.IP, From: "direct:6"}, {Name: e.Name, IP: "203.0.113.6"}} {
		if err := appendExitEvent(path, event); err != nil {
			t.Fatal(err)
		}
	}
	entries, err := readExitHistory(path)
	if err != nil || len(entries) != 3 || entries[1].From != "direct:6" || entries[1].ASN != e.ASN || entries[2].ASN != "" {
		t.Fatal(entries, err)
	}
	if fi, err := os.Stat(path); err != nil || fi.Mode().Perm() != 0600 {
		t.Fatal(fi, err)
	}
}

func TestNativeRules(t *testing.T) {
	for name, strategy := range nativeStrategy {
		st := &State{Final: name, Rules: []*Rule{{Out: "block", Items: []string{"ipv4"}}, {Out: name, Items: []string{"example.com"}}}}
		cfg, _ := sbConfig(st)
		rules := js(cfg["route"])
		want := 2
		if strategy == "prefer_ipv6" {
			want = 1
		}
		if strings.Count(rules, strategy) != want || !strings.Contains(rules, `"final":"direct"`) || strings.Contains(rules, name) {
			t.Errorf("%s: %s", name, rules)
		}
		if strings.Index(rules, "invert") > strings.Index(rules, "example.com") {
			t.Fatal("地址族规则顺序错误")
		}
		if strings.HasPrefix(name, "direct:") && !strings.Contains(rules, `"ip_version":`) {
			t.Fatal("缺少字面 IP 保护")
		}
	}
	items, _, err := parseItems("keyword:ipv4,keyword:match")
	got := compileRule(&Rule{Items: itemStrings(items)})
	if err != nil || !slices.Equal(got.keyword, []string{"ipv4", "match"}) || got.v4 {
		t.Fatal(got, err)
	}
}

func TestFailoverThreshold(t *testing.T) {
	var h healthWindow
	now := time.Now()
	for i := 0; i < 2; i++ {
		if h.next(now, "primary", false, true) != "" {
			t.Fatal("过早切换")
		}
	}
	if h.next(now, "primary", false, false) != "" {
		t.Fatal("备用不可用")
	}
	if h.next(now, "primary", false, true) != "backup" {
		t.Fatal("未切换")
	}
	h = healthWindow{changed: now}
	for i := 1; i < 3; i++ {
		if h.next(now.Add(time.Duration(i)*5*time.Minute), "backup", true, true) != "" {
			t.Fatal("过早恢复")
		}
	}
	if h.next(now.Add(15*time.Minute), "backup", true, true) != "primary" {
		t.Fatal("未恢复")
	}
}

func TestFailoverRules(t *testing.T) {
	st := &State{Failover: &Failover{Primary: "warp", Backup: "direct:6", Port: 30200, Secret: "test"}, Outbounds: []*Outbound{{Name: "warp", Config: map[string]any{"type": "direct"}}}, Rules: []*Rule{{Out: "warp", Items: []string{"example.org"}}, {Out: "direct", Items: []string{"other.org"}}}}
	cfg, _ := sbConfig(st)
	r := js(cfg["route"])
	if !strings.Contains(js(cfg["experimental"]), "127.0.0.1:30200") || strings.Count(r, "other.org") != 1 || strings.Index(r, `"clash_mode":"backup"`) < 0 || strings.Index(r, "ipv6_only") > strings.Index(r, `"outbound":"warp"`) {
		t.Fatal(r)
	}
}

func TestDualNodes(t *testing.T) {
	st := zoneState(newFakeCF())
	st.WS = nil
	st.Reality.PubPort = 443
	st.Token = "tok"
	st.AnyTLS = &AnyTLS{PubPort: 8443}
	st.Hy2 = newHy2(9000, 9000)
	original := subBase(st)
	if len(directNodes(st)) != 3 || !strings.Contains(directNodes(st)[1].link, "@"+st.TLS.Host) {
		t.Fatal("旧版链接变化")
	}
	st.NodeMode = "dual"
	if st.validateMode() == nil {
		t.Fatal("缺少 IPv6")
	}
	st.IP6 = "2001:db8::7"
	nodes := directNodes(st)
	if len(nodes) != 6 || subBase(st) != original || st.validateMode() != nil {
		t.Fatal(nodes)
	}
	for i, n := range nodes {
		u, err := url.Parse(n.link)
		want := st.IP4
		if i >= 3 {
			want = st.IP6
		}
		if err != nil || u.Hostname() != want || u.Query().Get("sni") != st.TLS.Host || !strings.Contains(n.clash, q(want)) {
			t.Fatalf("%s %v", n.name, err)
		}
	}
}

func TestSyncIPTransactional(t *testing.T) {
	for _, fail := range []string{"second", "state", ""} {
		t.Run("fail-"+fail, func(t *testing.T) {
			f := newFakeCF()
			st := zoneState(f)
			c := &CF{Token: "ta"}
			f.add("za", DNSRecord{Type: "TXT", Name: st.WS.Host, Content: "keep"})
			f.add("za", DNSRecord{Type: "AAAA", Name: st.TLS.Host, Content: "2001:db8::99"})
			old := f.names("za")
			st.IP4 = "203.0.113.18"
			mockCF(t, func(r *http.Request) (*http.Response, error) {
				if r.Method == "DELETE" {
					t.Fatal("不应删除解析")
				}
				if fail == "second" && r.Method == "PATCH" && strings.HasSuffix(r.URL.Path, "/"+st.WS.RecordID) {
					return cfResponse(403, `{"success":false}`), nil
				}
				return f.RoundTrip(r)
			})
			saved := false
			err := syncAddresses(st, c, func(*State) error {
				if fail == "state" {
					return errors.New("磁盘写入失败")
				}
				saved = true
				return nil
			})
			after := f.names("za")
			if fail != "" {
				if err == nil || saved || !slices.Equal(old, after) {
					t.Fatal(err, after)
				}
			} else if err != nil || !saved || len(after) != 4 || strings.Count(strings.Join(after, " "), st.IP4) != 2 || !slices.Contains(after, "TXT "+st.WS.Host+" keep") {
				t.Fatal(err, after)
			}
		})
	}
}

func TestFileRollback(t *testing.T) {
	dir := t.TempDir()
	original := filepath.Join(dir, "old")
	fresh := filepath.Join(dir, "new")
	if err := writeFileAtomic(original, []byte("old"), 0600); err != nil {
		t.Fatal(err)
	}
	undo, err := snapshotFiles(original, fresh)
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{original, fresh} {
		if err = writeFileAtomic(p, []byte("new"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err = undo.undo(nil); err != nil {
		t.Fatal(err)
	}
	if b, err := os.ReadFile(original); err != nil || string(b) != "old" || exists(fresh) {
		t.Fatal(err, string(b))
	}
}

func TestRegionHints(t *testing.T) {
	c := &http.Client{Transport: cfTransport(func(r *http.Request) (*http.Response, error) { return cfResponse(200, `{"GL":"US"}`), nil })}
	if regionHint(c, "https://example.test", youtubeRegion) != "US" || regionHint(c, "https://example.test", googleDomain) != "未知" {
		t.Fatal("地区信号混用")
	}
}

func TestRoutingFilesReload(t *testing.T) {
	dir := t.TempDir()
	initRoutingFiles(dir)
	path := filepath.Join(dir, "presets.json")
	clashPath := filepath.Join(dir, "clash-rules.yaml")
	custom := `[{"key":"work","label":"工作","items":"example.org,full:docs.test"}]`
	if err := os.WriteFile(path, []byte(custom), 0600); err != nil {
		t.Fatal(err)
	}
	if err := writePresetPins(filepath.Join(dir, "preset-pins.json"), map[string]bool{"work": true}); err != nil {
		t.Fatal(err)
	}
	const clash = "proxy-groups: []\nrules:\n  - MATCH,DIRECT\n"
	if err := os.WriteFile(clashPath, []byte(clash), 0600); err != nil {
		t.Fatal(err)
	}
	initRoutingFiles(dir)
	presets, pins, err := readPresets(dir)
	if err != nil || len(presets) != 1 || presets.byKey("WORK") == nil {
		t.Fatal(presets, err)
	}
	rule := presets.byKey("work").rule("direct:6", pins)
	if !rule.Pin || rule.Label != "工作" || strings.Join(rule.Items, ",") != "example.org,full:docs.test" {
		t.Fatal(rule)
	}
	config, err := subClash(&State{}, clashPath)
	if err != nil || !strings.HasSuffix(config, clash) || strings.Count(config, "proxy-groups:") != 1 {
		t.Fatal(config, err)
	}
	if err := os.WriteFile(path, []byte("[]"), 0600); err != nil {
		t.Fatal(err)
	}
	list, _, err := readPresets(dir)
	if err != nil || len(list) != 0 || !rule.Pin || rule.Items[0] != "example.org" {
		t.Fatal(list, rule, err)
	}
	for _, bad := range []string{`null`, `[{}]`, `[{"key":"work","label":"工作","items":"bad:rule"}]`,
		`[{"key":"work","label":"工作","items":"a.org"},{"key":"work","label":"重复","items":"b.org"}]`} {
		if err := os.WriteFile(path, []byte(bad), 0600); err != nil {
			t.Fatal(err)
		}
		if _, _, err := readPresets(dir); err == nil {
			t.Fatalf("应拒绝 %s", bad)
		}
	}
}

func TestFailoverParticipation(t *testing.T) {
	st := &State{IP4: "192.0.2.1", Outbounds: []*Outbound{{Name: "warp", Warp: &WarpAcct{}, Config: map[string]any{"type": "direct"}}},
		Failover: &Failover{Primary: "warp", Backup: "direct:4", Port: 30001, Secret: "test"}}
	check := func(want bool) {
		t.Helper()
		cfg, _ := sbConfig(st)
		if (st.activeFailover() != nil) != want || (cfg["experimental"] != nil) != want || strings.Contains(js(cfg["route"]), "clash_mode") != want {
			t.Fatal(js(cfg))
		}
	}
	check(false)
	st.Rules = []*Rule{{Out: "warp", Pin: true, Items: []string{"example.org"}}}
	check(false)
	st.Rules[0].Pin = false
	check(true)
	st.Rules = nil
	st.Final = "warp"
	check(true)
	if !slices.Equal(st.nativeFamilies(), []string{"direct:4"}) || configureFailover(st, "warp", "direct:6") == nil {
		t.Fatal("单栈配置错误")
	}
	st.IP4, st.IP6 = "", "2001:db8::1"
	if !slices.Equal(st.nativeFamilies(), []string{"direct:6"}) || configureFailover(st, "direct:4", "warp") == nil {
		t.Fatal("单栈配置错误")
	}
}

func TestCommandArguments(t *testing.T) {
	for _, args := range [][]string{{"uninstall", ""}, {"uninstall", "", "--local-only"}, {"uninstall", "--local-only", ""}, {"uninstall", "bad"}, {"nodes", "dual", ""}, {"nodes", "auto", "extra"}, {"nodes", ""}} {
		if validateArgs(args) == nil {
			t.Errorf("应拒绝 %q", args)
		}
	}
	for _, args := range [][]string{{"uninstall"}, {"uninstall", "--local-only"}, {"nodes", "dual"}} {
		if err := validateArgs(args); err != nil {
			t.Error(err)
		}
	}
}

func TestConsentRegion(t *testing.T) {
	for location, want := range map[string]string{
		"https://consent.youtube.com/m?gl=GB":             "GB",
		"https://consent.youtube.com.example.org/m?gl=GB": "未知 (HTTP 302)",
		"https://consent.youtube.com/m?gl=BAD":            "未知 (HTTP 302)",
	} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, location, http.StatusFound) }))
		got := regionHint(probeClient(nil, "tcp", time.Second), srv.URL, youtubeRegion)
		srv.Close()
		if got != want {
			t.Errorf("%s 得到 %s", location, got)
		}
	}
}

func TestMissingClashRules(t *testing.T) {
	path := filepath.Join(t.TempDir(), "clash-rules.yaml")
	config, err := subClash(&State{}, path)
	if err != nil || !strings.HasSuffix(config, string(defaultClashRules)) {
		t.Fatal(err, config)
	}
	if err := os.WriteFile(path, nil, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := subClash(&State{}, path); err == nil {
		t.Fatal("已有空文件应提示配置错误")
	}
}
