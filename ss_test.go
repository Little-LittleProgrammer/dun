package main

import (
	"encoding/base64"
	"strings"
	"testing"
)

func TestSSPasswordLength(t *testing.T) {
	want := map[string]int{
		"2022-blake3-aes-128-gcm":       16,
		"2022-blake3-aes-256-gcm":       32,
		"2022-blake3-chacha20-poly1305": 32,
	}
	for method, n := range want {
		pw := newSSPassword(method)
		raw, err := base64.StdEncoding.DecodeString(pw)
		if err != nil || len(raw) != n {
			t.Fatalf("%s 密码长度不对: got %d (err=%v), want %d", method, len(raw), err, n)
		}
	}
}

func TestSSLinksAndRoundTrip(t *testing.T) {
	pw := newSSPassword("2022-blake3-aes-128-gcm")

	t.Run("双栈独享端口同时出 IPv4 和 IPv6", func(t *testing.T) {
		st := &State{
			IP4:      "203.0.113.10",
			IP6:      "2001:db8::10",
			PortMode: portDirect,
			SS:       &SS{Port: 23456, PubPort: 23456, Method: "2022-blake3-aes-128-gcm", Password: pw},
		}
		ns := buildNodes(st)
		if len(ns) != 2 {
			t.Fatalf("预期 2 条节点，实际 %d", len(ns))
		}
		if !strings.HasSuffix(ns[0].name, "-SS") || !strings.HasSuffix(ns[1].name, "-SS-IPv6") {
			t.Fatalf("节点命名不对: %q %q", ns[0].name, ns[1].name)
		}
		for i, wantAddr := range []string{"203.0.113.10", "2001:db8::10"} {
			o, err := parseSS(ns[i].link)
			if err != nil {
				t.Fatalf("parseSS 失败 (%s): %v", ns[i].link, err)
			}
			if o.Config["server"] != wantAddr || o.Config["server_port"] != 23456 || o.Config["method"] != st.SS.Method || o.Config["password"] != pw {
				t.Fatalf("解析回读不匹配: %+v", o.Config)
			}
		}
	})

	t.Run("双栈 NAT 映射端口时 IPv4 用外网端口、IPv6 用本机端口", func(t *testing.T) {
		st := &State{
			IP4:      "203.0.113.10",
			IP6:      "2001:db8::10",
			PortMode: portMapped,
			SS:       &SS{Port: 23456, PubPort: 45678, Method: "2022-blake3-aes-128-gcm", Password: pw},
		}
		ts := ssTargets(st)
		if len(ts) != 2 || ts[0].port != 45678 || ts[1].port != 23456 {
			t.Fatalf("NAT 端口映射不对: %+v", ts)
		}
		if !st.hasMappedPorts() {
			t.Fatal("hasMappedPorts 应识别 SS 的端口映射")
		}
		for i, mode := range []string{"ipv4", "ipv6"} {
			st.NodeMode = mode
			if got := ssTargets(st); len(got) != 1 || got[0] != ts[i] {
				t.Errorf("%s 模式下 SS 节点地址或映射端口错误: %+v", mode, got)
			}
		}
	})

	t.Run("纯 IPv6 机器", func(t *testing.T) {
		st := &State{
			IP6: "2001:db8::20",
			SS:  &SS{Port: 31000, PubPort: 31000, Method: "2022-blake3-chacha20-poly1305", Password: newSSPassword("2022-blake3-chacha20-poly1305")},
		}
		ns := buildNodes(st)
		if len(ns) != 1 || !strings.HasSuffix(ns[0].name, "-SS") {
			t.Fatalf("纯 IPv6 节点不对: %+v", ns)
		}
		o, err := parseSS(ns[0].link)
		if err != nil || o.Config["server"] != "2001:db8::20" || o.Config["server_port"] != 31000 {
			t.Fatalf("纯 IPv6 链接解析失败: %v %+v", err, o)
		}
	})
}

func TestSSConfigAndClashAutoExclude(t *testing.T) {
	pw := newSSPassword("2022-blake3-aes-128-gcm")

	// 仅装 SS：不需要 TLS，Clash 自动选择不加 exclude-filter，避免空组
	onlySS := &State{
		IP4: "203.0.113.10",
		SS:  &SS{Port: 23456, PubPort: 23456, Method: "2022-blake3-aes-128-gcm", Password: pw},
	}
	if !onlySS.installed() || onlySS.needTLS() {
		t.Fatalf("仅装 SS 状态不对: installed=%v needTLS=%v", onlySS.installed(), onlySS.needTLS())
	}
	cfg, n := sbConfig(onlySS)
	if n != 1 {
		t.Fatalf("预期 1 个入站，实际 %d", n)
	}
	inb := cfg["inbounds"].([]any)[0].(map[string]any)
	if inb["type"] != "shadowsocks" || inb["tag"] != "ss2022" || inb["method"] != "2022-blake3-aes-128-gcm" || inb["password"] != pw {
		t.Fatalf("sing-box 入站不对: %+v", inb)
	}
	if !reservedNames["ss2022"] {
		t.Fatal("reservedNames 应包含 ss2022")
	}
	clash, err := subClash(onlySS, "clash-rules.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(clash, "exclude-filter") {
		t.Fatal("仅装 SS 时 Clash 自动选择不应加 exclude-filter")
	}

	// 同时装 Reality + SS：Clash 自动选择必须排除 SS，防小白误用 SS 直连
	both := &State{
		IP4:     "203.0.113.10",
		IP6:     "2001:db8::10",
		TLS:     &TLSHost{Host: "n.example.com"},
		Reality: &Reality{Port: 443, PubPort: 443, Fallback: 43560, UUID: "u", PublicKey: "k", ShortID: "s"},
		SS:      &SS{Port: 23456, PubPort: 23456, Method: "2022-blake3-aes-128-gcm", Password: pw},
	}
	clash, err = subClash(both, "clash-rules.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(clash, `exclude-filter: "-SS(-IPv6)?$"`) {
		t.Fatalf("同时装 Reality+SS 时，自动选择应排除 SS 节点:\n%s", clash)
	}
	custom := strings.Replace(clash, "-SS(-IPv6)?$", "custom-filter", 1)
	if excludeSSFromAuto(custom) != custom {
		t.Fatal("自动选择组已有的自定义过滤条件应保留")
	}
	if !both.udpPortBusy(23456, "hy2") || both.udpPortBusy(23456, "ss") {
		t.Fatal("udpPortBusy 判重不对")
	}

	// WARP/WG 出站的 listen_port 与 SS/Hy2 跳跃端口段互不冲突
	both.Outbounds = []*Outbound{{Name: "warp", Endpoint: true, Config: map[string]any{"listen_port": 31234}}}
	if !both.udpPortBusy(31234, "ss") || !both.udpPortBusy(31234, "hy2") {
		t.Fatal("udpPortBusy 应识别 WARP/WG 的 listen_port")
	}
	for i := 0; i < 20; i++ {
		a, b := freeUDPRange(both, 2000, 41234)
		if a == 0 {
			continue
		}
		if (23456 >= a && 23456 <= b) || (31234 >= a && 31234 <= b) || (41234 >= a && 41234 <= b) {
			t.Fatalf("freeUDPRange %d-%d 撞上了已占 UDP 端口", a, b)
		}
	}
}
