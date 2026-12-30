package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path"
	"runtime"
	"strings"
	"time"
)

func sbArch() string {
	switch runtime.GOARCH {
	case "arm":
		return "armv7"
	default:
		return runtime.GOARCH
	}
}

// 跟 releases/latest 的跳转拿版本号，不走 API，免得被限流
func ghLatest(repo string) string {
	c := &http.Client{Timeout: 20 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := c.Get("https://github.com/" + repo + "/releases/latest")
	if err != nil {
		return ""
	}
	resp.Body.Close()
	loc := resp.Header.Get("Location")
	if i := strings.LastIndex(loc, "/tag/"); i >= 0 {
		return strings.TrimPrefix(loc[i+5:], "v")
	}
	return ""
}

func sbVersion() string {
	out, err := runOut(sbBin, "version")
	if err != nil {
		return ""
	}
	f := strings.Fields(strings.SplitN(out, "\n", 2)[0])
	if len(f) >= 3 {
		return f[2]
	}
	return ""
}

func sbInstall(ver string) {
	if ver == "" {
		ver = ghLatest("SagerNet/sing-box")
	}
	if ver == "" {
		die("拿不到 sing-box 最新版本号，检查能不能访问 GitHub")
	}
	// 一律用 musl 静态包：不带后缀的那版要 glibc 的加载器，Alpine 上跑不起来；官方 deb、rpm、apk 装的也是这一版
	u := fmt.Sprintf("https://github.com/SagerNet/sing-box/releases/download/v%s/sing-box-%s-linux-%s-musl.tar.gz", ver, ver, sbArch())
	info("下载 sing-box %s (%s)", ver, sbArch())
	c := &http.Client{Timeout: 5 * time.Minute}
	resp, err := c.Get(u)
	if err != nil || resp.StatusCode != 200 {
		die("sing-box 下载失败: %s", u)
	}
	defer resp.Body.Close()
	gz, err := gzip.NewReader(resp.Body)
	if err != nil {
		die("sing-box 包解不开: %v", err)
	}
	tr := tar.NewReader(gz)
	os.MkdirAll(path.Dir(sbBin), 0755)
	for {
		h, err := tr.Next()
		if err != nil {
			die("包里没找到 sing-box")
		}
		if path.Base(h.Name) != "sing-box" || h.Typeflag != tar.TypeReg {
			continue
		}
		f, err := os.OpenFile(sbBin+".new", os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0755)
		if err != nil {
			die("%v", err)
		}
		_, err = io.Copy(f, tr)
		f.Close()
		if err != nil {
			die("sing-box 下载不完整: %v", err)
		}
		break
	}
	if exists(sbBin) {
		os.Rename(sbBin, sbBin+".old")
	}
	os.Rename(sbBin+".new", sbBin)
	if sbVersion() == "" {
		die("sing-box 跑不起来")
	}
	ok("sing-box %s", sbVersion())
}

func sbConfig(st *State) (map[string]any, int) {
	var inb []any
	user := "dun"
	if r := st.Reality; r != nil {
		inb = append(inb, map[string]any{
			"type": "vless", "tag": "reality", "listen": listenAll(), "listen_port": r.Port,
			"users": []any{map[string]any{"name": user, "uuid": r.UUID, "flow": "xtls-rprx-vision"}},
			"tls": map[string]any{"enabled": true, "server_name": st.TLS.Host,
				"reality": map[string]any{"enabled": true,
					"handshake":   map[string]any{"server": "127.0.0.1", "server_port": r.Fallback},
					"private_key": r.PrivateKey, "short_id": []string{r.ShortID}}},
		})
	}
	if a := st.AnyTLS; a != nil {
		in := map[string]any{
			"type": "anytls", "tag": "anytls", "listen": listenAll(), "listen_port": a.Port,
			"users": []any{map[string]any{"name": user, "password": a.Password}},
			"tls": map[string]any{"enabled": true, "server_name": st.TLS.Host, "alpn": []string{"h2", "http/1.1"},
				"certificate_path": certFile, "key_path": keyFile},
		}
		if len(a.Padding) > 0 {
			in["padding_scheme"] = a.Padding
		}
		inb = append(inb, in)
	}
	if h := st.Hy2; h != nil {
		in := map[string]any{
			"type": "hysteria2", "tag": "hy2", "listen": listenAll(), "listen_port": h.Port,
			"users": []any{map[string]any{"name": user, "password": h.Password}},
			"tls": map[string]any{"enabled": true, "server_name": st.TLS.Host, "alpn": []string{"h3"},
				"certificate_path": certFile, "key_path": keyFile},
		}
		in["obfs"] = map[string]any{"type": "gecko", "password": h.Obfs,
			"min_packet_size": h.MinPkt, "max_packet_size": h.MaxPkt}
		inb = append(inb, in)
	}
	if w := st.WS; w != nil {
		inb = append(inb, map[string]any{
			"type": "vless", "tag": "ws", "listen": "127.0.0.1", "listen_port": w.Inner,
			"users":     []any{map[string]any{"name": user, "uuid": w.UUID}},
			"transport": map[string]any{"type": "ws", "path": w.Path},
		})
	}
	if s := st.SS; s != nil {
		inb = append(inb, map[string]any{
			"type": "shadowsocks", "tag": "ss2022", "listen": listenAll(), "listen_port": s.Port,
			"method": s.Method, "password": s.Password,
		})
	}
	n := len(inb)
	// 服务端只拦两样：BT（商家看到会封机）和访问内网地址
	rules := []any{
		map[string]any{"action": "sniff"},
		map[string]any{"protocol": "bittorrent", "action": "reject"},
		map[string]any{"ip_is_private": true, "action": "reject"},
	}
	outs := []any{map[string]any{"type": "direct", "tag": "direct"}}
	var eps []any
	for _, o := range st.Outbounds {
		c := cloneMap(o.Config)
		c["tag"] = o.Name
		if o.Endpoint {
			eps = append(eps, c)
		} else {
			outs = append(outs, c)
		}
	}
	// 本机测试入口：dun 测出站时走正在跑的 sing-box，用户名决定走哪个出站
	if len(st.Outbounds) > 0 && st.TestPort > 0 {
		var users []any
		for _, o := range st.Outbounds {
			u := testUser(o.Name)
			users = append(users, map[string]any{"username": u, "password": st.TestPass})
			rules = append(rules, map[string]any{"inbound": []string{testTag}, "auth_user": []string{u}, "outbound": o.Name})
		}
		inb = append(inb, map[string]any{"type": "mixed", "tag": testTag, "listen": "127.0.0.1",
			"listen_port": st.TestPort, "users": users})
	}
	rr, sets := routeRules(st)
	route := map[string]any{"rules": append(rules, rr...)}
	if len(sets) > 0 {
		route["rule_set"] = sets
	}
	if len(st.Outbounds) > 0 || len(st.Rules) > 0 || st.Final != "" {
		route["final"] = routeTag(finalOut(st))
	}
	cfg := map[string]any{
		"log":       map[string]any{"level": "warn", "timestamp": true},
		"inbounds":  inb,
		"outbounds": outs,
		"route":     route,
	}
	if f := st.activeFailover(); f != nil {
		cfg["experimental"] = map[string]any{"clash_api": map[string]any{
			"external_controller": f.address(), "secret": f.Secret, "default_mode": "primary",
		}}
	}
	if len(eps) > 0 {
		cfg["endpoints"] = eps
	}
	return cfg, n
}

// 出站和规则是用户填的：先在临时文件上检查，过了才能保存、重启
func tryConfig(st *State) error {
	if err := ensureRuleSets(st); err != nil {
		return fmt.Errorf("规则集下载失败：%v", err)
	}
	cfg, _ := sbConfig(st)
	b, _ := json.MarshalIndent(cfg, "", "  ")
	tmp := sbConf + ".try"
	if err := writeFileAtomic(tmp, b, 0600); err != nil {
		return err
	}
	defer os.Remove(tmp)
	if out, err := runOut(sbBin, "check", "-c", tmp); err != nil {
		return fmt.Errorf("sing-box 配置检查不通过：%s", sbErr(out))
	}
	return nil
}

func applyAll(st *State) {
	if err := applyConfig(st, nil); err != nil {
		die("配置应用失败：%v", err)
	}
}

func saveIPChange(st *State) error {
	if st.installed() {
		cfg, _ := sbConfig(st)
		next, _ := json.MarshalIndent(cfg, "", "  ")
		cur, err := os.ReadFile(sbConf)
		if err != nil || !bytes.Equal(next, cur) {
			return applyConfig(st, nil)
		}
	}
	return st.persist()
}

// 文件恢复先于旧服务重启，确保旧证书、配置和订阅状态配套。
func snapshotFiles(paths ...string) (rollback, error) {
	var undo rollback
	for _, file := range paths {
		data, err := os.ReadFile(file)
		if os.IsNotExist(err) {
			undo = append(undo, func() error {
				err := os.Remove(file)
				if os.IsNotExist(err) {
					return nil
				}
				return err
			})
			continue
		}
		if err != nil {
			return nil, err
		}
		fi, err := os.Stat(file)
		if err != nil {
			return nil, err
		}
		undo = append(undo, func() error { return writeFileAtomic(file, data, fi.Mode().Perm()) })
	}
	return undo, nil
}

// prepare 在配置检查前安装配套证书和凭据，失败时和状态文件一起恢复。
func applyConfig(st *State, prepare func() error) (err error) {
	paths := []string{statePath, sbConf}
	if prepare != nil {
		paths = append(paths, cfPath, certFile, keyFile)
	}
	undo, err := snapshotFiles(paths...)
	if err != nil {
		return err
	}
	old, prev := loadState(), cfCur
	restarted := false
	defer func() {
		if err == nil {
			return
		}
		cfCur = prev
		err = undo.undo(err)
		if restarted {
			if restoreErr := startConfigured(old); restoreErr != nil {
				err = errors.Join(err, fmt.Errorf("恢复原服务失败：%w", restoreErr))
			}
		}
	}()
	if prepare != nil {
		if err = prepare(); err != nil {
			return err
		}
	}
	if st.installed() {
		if err = tryConfig(st); err != nil {
			return err
		}
	}
	cfg, _ := sbConfig(st)
	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	if err = writeFileAtomic(sbConf, data, 0600); err != nil {
		return err
	}
	if err = st.persist(); err != nil {
		return err
	}
	restarted = true
	if err = startConfigured(st); err != nil {
		return err
	}
	cleanRuleSets(st)
	return nil
}

func startConfigured(st *State) error {
	hopApply(st)
	if !st.installed() {
		svcDisable(svcBox)
		svcDisable(svcWeb)
		info("没有协议了，服务已停")
		return nil
	}
	for _, svc := range []string{svcBox, svcWeb} {
		svcEnable(svc)
		if err := svcDo("restart", svc); err != nil {
			return fmt.Errorf("重启 %s 失败：%w", svc, err)
		}
	}
	// 等端口起来再报成功
	want := []int{}
	if st.Reality != nil {
		want = append(want, st.Reality.Port, st.Reality.Fallback)
	}
	if st.AnyTLS != nil {
		want = append(want, st.AnyTLS.Port)
	}
	if st.WS != nil {
		want = append(want, st.WS.Port, st.WS.Inner)
	}
	if st.TestPort > 0 && len(st.Outbounds) > 0 {
		want = append(want, st.TestPort)
	}
	if f := st.activeFailover(); f != nil {
		want = append(want, f.Port)
	}
	if st.SS != nil {
		want = append(want, st.SS.Port)
	}
	for i := 0; i < 20; i++ {
		bad := 0
		for _, p := range want {
			if portOwner(p) != "ours" {
				bad = p
			}
		}
		if st.Hy2 != nil && udpOwner(st.Hy2.Port) != "ours" {
			bad = st.Hy2.Port
		}
		if st.SS != nil && udpOwner(st.SS.Port) != "ours" {
			bad = st.SS.Port
		}
		if bad == 0 && svcActive(svcWeb) && svcActive(svcBox) {
			ok("服务已运行")
			return nil
		}
		if i == 19 {
			svcLog(30, false)
			if bad == 0 {
				break
			}
			return fmt.Errorf("端口 %d 没起来，看上面的日志", bad)
		}
		time.Sleep(300 * time.Millisecond)
	}
	return errors.New("服务启动超时")
}

// ── Hysteria2 端口跳跃 ───────────────────────────────
// 把一段 UDP 端口转到 hy2 端口上；dun 服务启动时会重新加一遍，重启机器也不丢
const hopTag = "dun-hy2"

func hopClear() {
	for _, bin := range []string{"iptables", "ip6tables"} {
		if !have(bin) {
			continue
		}
		out, _ := runOut(bin, "-t", "nat", "-S", "PREROUTING")
		for _, l := range strings.Split(out, "\n") {
			if strings.HasPrefix(l, "-A ") && strings.Contains(l, hopTag) {
				run(bin, append([]string{"-t", "nat", "-D"}, strings.Fields(l)[1:]...)...)
			}
		}
	}
}

func hopApply(st *State) {
	hopClear()
	h := st.Hy2
	if h == nil || h.HopStart == 0 {
		return
	}
	rng := fmt.Sprintf("%d:%d", h.HopStart, h.HopEnd)
	added := false
	for _, bin := range []string{"iptables", "ip6tables"} {
		if have(bin) && run(bin, "-t", "nat", "-A", "PREROUTING", "-p", "udp", "--dport", rng,
			"-m", "comment", "--comment", hopTag, "-j", "REDIRECT", "--to-ports", fmt.Sprint(h.Port)) == nil {
			added = true
		}
	}
	if !added {
		warn("端口跳跃规则加不上，只能用单端口 %d", h.Port)
	}
}
