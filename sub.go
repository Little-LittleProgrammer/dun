package main

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	wetestV4 = "https://www.wetest.vip/page/cloudflare/address_v4.html"
	wetestV6 = "https://www.wetest.vip/page/cloudflare/address_v6.html"
)

// 和 yx-auto 内置的优选域名一致
var builtinDomains = []string{
	"cloudflare.182682.xyz", "freeyx.cloudflare88.eu.org", "bestcf.top", "cdn.2020111.xyz",
	"cf.0sm.com", "cf.090227.xyz", "cf.zhetengsha.eu.org", "cfip.1323123.xyz",
	"cloudflare-ip.mofashi.ltd", "cf.877771.xyz", "xn--b6gac.eu.org",
}

type CFAddr struct {
	Addr string `json:"addr"`
	Port int    `json:"port"`
	Name string `json:"name"`
}

type wetestCache struct {
	Time    time.Time `json:"time"`
	Items   []CFAddr  `json:"items"`
	Domains []string  `json:"domains"` // 检查过、确实解析到 CF 的内置域名
	Checked bool      `json:"checked"`
}

var cfNets = func() []*net.IPNet {
	var ns []*net.IPNet
	for _, c := range strings.Fields(`173.245.48.0/20 103.21.244.0/22 103.22.200.0/22 103.31.4.0/22 141.101.64.0/18
		108.162.192.0/18 190.93.240.0/20 188.114.96.0/20 197.234.240.0/22 198.41.128.0/17 162.158.0.0/15
		104.16.0.0/13 104.24.0.0/14 172.64.0.0/13 131.0.72.0/22 2400:cb00::/32 2606:4700::/32 2803:f800::/32
		2405:b500::/32 2405:8100::/32 2a06:98c0::/29 2c0f:f248::/32`) {
		_, n, _ := net.ParseCIDR(c)
		ns = append(ns, n)
	}
	return ns
}()

func isCFIP(s string) bool {
	ip := net.ParseIP(s)
	if ip == nil {
		return false
	}
	for _, n := range cfNets {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

// 优选域名会过期、被抢注，解析不到 CF 的一律不用
func aliveDomains() []string {
	var mu sync.Mutex
	var wg sync.WaitGroup
	alive := map[string]bool{}
	for _, d := range builtinDomains {
		wg.Add(1)
		go func(d string) {
			defer wg.Done()
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			ips, err := net.DefaultResolver.LookupHost(ctx, d)
			if err != nil || len(ips) == 0 {
				return
			}
			for _, ip := range ips {
				if !isCFIP(ip) {
					return
				}
			}
			mu.Lock()
			alive[d] = true
			mu.Unlock()
		}(d)
	}
	wg.Wait()
	var res []string
	for _, d := range builtinDomains {
		if alive[d] {
			res = append(res, d)
		}
	}
	return res
}

var (
	reRow  = regexp.MustCompile(`(?s)<tr.*?</tr>`)
	reCell = regexp.MustCompile(`(?s)data-label="线路名称">(.+?)</td>.*?data-label="优选地址">([\d.:a-fA-F]+)</td>.*?data-label="数据中心">(.+?)</td>`)
	reTag  = regexp.MustCompile(`<[^>]*>`)
	reHost = regexp.MustCompile(`^([a-zA-Z0-9]([a-zA-Z0-9-]*[a-zA-Z0-9])?\.)+[a-zA-Z][a-zA-Z0-9-]*$`)
)

func fetchWetest(u string) ([]CFAddr, error) {
	req, _ := http.NewRequest("GET", u, nil)
	req.Header.Set("User-Agent", "Mozilla/5.0")
	resp, err := (&http.Client{Timeout: 20 * time.Second}).Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	var res []CFAddr
	count := map[string]int{}
	for _, row := range reRow.FindAllString(string(b), -1) {
		m := reCell.FindStringSubmatch(row)
		if m == nil {
			continue
		}
		isp := strings.TrimSpace(reTag.ReplaceAllString(m[1], ""))
		colo := strings.TrimSpace(reTag.ReplaceAllString(m[3], ""))
		key := isp
		if colo != "" {
			key += "-" + colo
		}
		count[key]++
		res = append(res, CFAddr{Addr: m[2], Port: 443, Name: fmt.Sprintf("优选-%s-%02d", key, count[key])})
	}
	return res, nil
}

func refreshWetest(st *State) (int, error) {
	c := loadWetest()
	c.Domains, c.Checked = aliveDomains(), true
	items, err := fetchWetest(wetestV4)
	if err == nil && st.CFIP.V6 {
		if v6, e := fetchWetest(wetestV6); e == nil {
			items = append(items, v6...)
		}
	}
	var good []CFAddr
	for _, it := range items {
		if isCFIP(it.Addr) {
			good = append(good, it)
		}
	}
	if err == nil && len(good) == 0 {
		err = fmt.Errorf("页面里没解析出地址")
	}
	if err == nil {
		c.Items, c.Time = good, time.Now()
	}
	b, _ := json.Marshal(c)
	writeFileAtomic(wetestPath, b, 0600)
	return len(good), err
}

func loadWetest() wetestCache {
	var c wetestCache
	if b, err := os.ReadFile(wetestPath); err == nil {
		json.Unmarshal(b, &c)
	}
	return c
}

// 自选地址一行一个：地址[:端口][#备注]
func customAddrs() []CFAddr {
	f, err := os.Open(customPath)
	if err != nil {
		return nil
	}
	defer f.Close()
	var res []CFAddr
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		if a, ok := parseAddr(sc.Text()); ok {
			res = append(res, a)
		}
	}
	return res
}

func parseAddr(line string) (CFAddr, bool) {
	line = strings.TrimSpace(line)
	if line == "" || strings.HasPrefix(line, "#") {
		return CFAddr{}, false
	}
	name := ""
	if i := strings.Index(line, "#"); i >= 0 {
		name = strings.TrimSpace(line[i+1:])
		line = strings.TrimSpace(line[:i])
	}
	addr, port := line, 443
	if strings.HasPrefix(line, "[") {
		if j := strings.Index(line, "]"); j > 0 {
			addr = line[1:j]
			if p, err := strconv.Atoi(strings.TrimPrefix(line[j+1:], ":")); err == nil {
				port = p
			}
		}
	} else if strings.Count(line, ":") == 1 {
		h, p, _ := strings.Cut(line, ":")
		if n, err := strconv.Atoi(p); err == nil {
			addr, port = h, n
		}
	}
	if port < 1 || port > 65535 || (net.ParseIP(addr) == nil && !reHost.MatchString(addr)) {
		return CFAddr{}, false
	}
	if name == "" {
		name = addr
	}
	return CFAddr{Addr: addr, Port: port, Name: "自选-" + name}, true
}

func cfAddrs(st *State) []CFAddr {
	var res []CFAddr
	if !st.CFIP.NoWetest {
		res = append(res, loadWetest().Items...)
	}
	if !st.CFIP.NoDomains {
		ds := builtinDomains
		if c := loadWetest(); c.Checked {
			ds = c.Domains
		}
		for _, d := range ds {
			res = append(res, CFAddr{Addr: d, Port: 443, Name: "优选-" + d})
		}
	}
	return append(res, customAddrs()...)
}

// ── 链接 ─────────────────────────────────────────────
func nodeName() string {
	h, _ := os.Hostname()
	h = strings.Split(h, ".")[0]
	if h == "" {
		h = "vps"
	}
	return h
}

func hostPort(a string, p int) string {
	if strings.Contains(a, ":") && !strings.HasPrefix(a, "[") {
		a = "[" + a + "]"
	}
	return a + ":" + strconv.Itoa(p)
}

func frag(s string) string { return url.PathEscape(s) }

func linkReality(st *State, name, addr string) string {
	r := st.Reality
	return fmt.Sprintf("vless://%s@%s?encryption=none&flow=xtls-rprx-vision&security=reality&sni=%s&fp=chrome&pbk=%s&sid=%s&type=tcp#%s",
		r.UUID, hostPort(addr, r.PubPort), st.TLS.Host, r.PublicKey, r.ShortID, frag(name))
}

func linkAnyTLS(st *State, name, addr string) string {
	a := st.AnyTLS
	return fmt.Sprintf("anytls://%s@%s/?sni=%s#%s", a.Password, hostPort(addr, a.PubPort), st.TLS.Host, frag(name))
}

func linkHy2(st *State, name, addr string) string {
	h := st.Hy2
	v := url.Values{}
	v.Set("sni", st.TLS.Host)
	v.Set("obfs", "gecko")
	v.Set("obfs-password", h.Obfs)
	if h.HopStart > 0 {
		v.Set("mport", fmt.Sprintf("%d-%d", h.HopStart, h.HopEnd))
	}
	return fmt.Sprintf("hysteria2://%s@%s/?%s#%s", h.Password, hostPort(addr, h.PubPort), v.Encode(), frag(name))
}

func linkWS(st *State, a CFAddr) string {
	w := st.WS
	return fmt.Sprintf("vless://%s@%s?encryption=none&security=tls&sni=%s&fp=chrome&type=ws&host=%s&path=%s#%s",
		w.UUID, hostPort(a.Addr, a.Port), w.Host, w.Host, url.QueryEscape(w.Path), frag(a.Name))
}

type ssTarget struct {
	addr, suffix string
	port         int
}

func ssTargets(st *State) []ssTarget {
	s := st.SS
	if s == nil {
		return nil
	}
	var ts []ssTarget
	if st.IP4 != "" && st.NodeMode != "ipv6" {
		ts = append(ts, ssTarget{addr: st.IP4, port: s.PubPort, suffix: "-SS"})
	}
	if st.IP6 != "" && st.NodeMode != "ipv4" {
		if st.IP4 == "" {
			ts = append(ts, ssTarget{addr: st.IP6, port: s.PubPort, suffix: "-SS"})
		} else {
			p6 := s.PubPort
			if st.PortMode == portMapped {
				p6 = s.Port
			}
			ts = append(ts, ssTarget{addr: st.IP6, port: p6, suffix: "-SS-IPv6"})
		}
	}
	return ts
}

func linkSS(s *SS, addr string, port int, name string) string {
	ui := base64.RawURLEncoding.EncodeToString([]byte(s.Method + ":" + s.Password))
	return fmt.Sprintf("ss://%s@%s#%s", ui, hostPort(addr, port), frag(name))
}

type node struct {
	name, link, clash string
}

func q(s string) string { return strconv.Quote(s) }

func (st *State) validateMode() error {
	switch st.NodeMode {
	case "", "auto":
		return nil
	case "ipv4", "ipv6", "dual":
		if st.NodeMode != "ipv6" && st.IP4 == "" || st.NodeMode != "ipv4" && st.IP6 == "" {
			return fmt.Errorf("%s 模式缺少公网地址，先用 dun nodes auto 或 dun syncip", st.NodeMode)
		}
		return nil
	default:
		return fmt.Errorf("用法：dun nodes <auto|ipv4|ipv6|dual>")
	}
}

func setNodeMode(st *State, mode string) error {
	if mode == "" {
		return fmt.Errorf("当前 %s，用法：dun nodes <auto|ipv4|ipv6|dual>", first(st.NodeMode, "auto"))
	}
	next := *st
	next.NodeMode = mode
	if err := next.validateMode(); err != nil {
		return err
	}
	if err := next.persist(); err != nil {
		return err
	}
	*st = next
	ok("直连节点使用 %s，客户端请刷新订阅。请确认对应地址族的公网端口可达", mode)
	if st.installed() {
		showLinks(st)
	}
	return nil
}

func directNodes(st *State) []node {
	if st.TLS == nil {
		return nil
	}
	type address struct{ reality, tls, suffix string }
	addrs := []address{{strings.Trim(st.srvAddr(), "[]"), st.TLS.Host, ""}}
	v4 := address{st.IP4, st.IP4, "-v4"}
	v6 := address{st.IP6, st.IP6, "-v6"}
	switch st.NodeMode {
	case "ipv4":
		addrs = []address{v4}
	case "ipv6":
		addrs = []address{v6}
	case "dual":
		addrs = []address{v4, v6}
	}
	var ns []node
	base := nodeName()
	for _, addr := range addrs {
		if st.Reality != nil {
			n := base + "-Reality" + addr.suffix
			r := st.Reality
			ns = append(ns, node{n, linkReality(st, n, addr.reality), fmt.Sprintf(`  - name: %s
    type: vless
    server: %s
    port: %d
    uuid: %s
    network: tcp
    tls: true
    udp: true
    flow: xtls-rprx-vision
    servername: %s
    client-fingerprint: chrome
    reality-opts:
      public-key: %s
      short-id: %s
`, q(n), q(addr.reality), r.PubPort, r.UUID, st.TLS.Host, r.PublicKey, q(r.ShortID))})
		}
		if st.AnyTLS != nil {
			n := base + "-AnyTLS" + addr.suffix
			a := st.AnyTLS
			ns = append(ns, node{n, linkAnyTLS(st, n, addr.tls), fmt.Sprintf(`  - name: %s
    type: anytls
    server: %s
    port: %d
    password: %s
    sni: %s
    client-fingerprint: chrome
    udp: true
`, q(n), q(addr.tls), a.PubPort, q(a.Password), st.TLS.Host)})
		}
		if h := st.Hy2; h != nil {
			n := base + "-Hy2" + addr.suffix
			extra := ""
			if h.HopStart > 0 {
				extra += fmt.Sprintf("    ports: %d-%d\n    hop-interval: %d\n", h.HopStart, h.HopEnd, h.HopSec)
			}
			extra += fmt.Sprintf("    obfs: gecko\n    obfs-password: %s\n    obfs-min-packet-size: %d\n    obfs-max-packet-size: %d\n",
				q(h.Obfs), h.CMinPkt, h.CMaxPkt)
			ns = append(ns, node{n, linkHy2(st, n, addr.tls), fmt.Sprintf(`  - name: %s
    type: hysteria2
    server: %s
    port: %d
%s    password: %s
    sni: %s
    alpn: [h3]
`, q(n), q(addr.tls), h.PubPort, extra, q(h.Password), st.TLS.Host)})
		}
	}
	return ns
}

func buildNodes(st *State) []node {
	ns := directNodes(st)
	base := nodeName()
	if st.WS != nil {
		w := st.WS
		addrs := append([]CFAddr{{Addr: w.Host, Port: 443, Name: base + "-CF-WS"}}, cfAddrs(st)...)
		seen := map[string]int{}
		for _, a := range addrs {
			a.Name = strings.NewReplacer(`"`, "", `\`, "").Replace(a.Name)
			seen[a.Name]++
			if c := seen[a.Name]; c > 1 {
				a.Name = fmt.Sprintf("%s-%d", a.Name, c)
			}
			ns = append(ns, node{a.Name, linkWS(st, a), fmt.Sprintf(`  - name: %s
    type: vless
    server: %s
    port: %d
    uuid: %s
    network: ws
    tls: true
    udp: true
    servername: %s
    client-fingerprint: chrome
    ws-opts:
      path: %s
      headers:
        Host: %s
`, q(a.Name), q(a.Addr), a.Port, w.UUID, w.Host, q(w.Path), w.Host)})
		}
	}
	if s := st.SS; s != nil {
		for _, t := range ssTargets(st) {
			n := base + t.suffix
			ns = append(ns, node{n, linkSS(s, t.addr, t.port, n), fmt.Sprintf(`  - name: %s
    type: ss
    server: %s
    port: %d
    cipher: %s
    password: %s
    udp: true
`, q(n), q(t.addr), t.port, s.Method, q(s.Password))})
		}
	}
	return ns
}

func subV2ray(st *State) string {
	var ls []string
	for _, n := range buildNodes(st) {
		ls = append(ls, n.link)
	}
	return base64.StdEncoding.EncodeToString([]byte(strings.Join(ls, "\n")))
}

const clashHead = `mixed-port: 7890
allow-lan: false
mode: rule
log-level: info
ipv6: true
unified-delay: true
tcp-concurrent: true
find-process-mode: strict

geodata-mode: true
geo-auto-update: true
geo-update-interval: 24
geox-url:
  geoip: https://testingcf.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@release/geoip.dat
  geosite: https://testingcf.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@release/geosite.dat
  mmdb: https://testingcf.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@release/country.mmdb
  asn: https://testingcf.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@release/GeoLite2-ASN.mmdb

sniffer:
  enable: true
  parse-pure-ip: true
  sniff:
    HTTP:
      ports: [80, 8080-8880]
      override-destination: true
    TLS:
      ports: [443, 8443]
    QUIC:
      ports: [443, 8443]

# 防 DNS 泄露：
# 默认上游是国外 DoH，respect-rules 让它按分流规则走代理出去，
# 国内 DNS 只用来解析国内域名、节点域名和直连流量
dns:
  enable: true
  ipv6: true
  respect-rules: true
  enhanced-mode: fake-ip
  fake-ip-range: 198.18.0.1/16
  fake-ip-filter:
    - "*.lan"
    - "*.local"
    - "+.msftconnecttest.com"
    - "+.msftncsi.com"
    - "time.*.com"
    - "ntp.*.com"
    - "+.stun.*.*"
    - "geosite:private"
    - "geosite:connectivity-check"
  default-nameserver:
    - 223.5.5.5
    - 119.29.29.29
  nameserver:
    - https://1.1.1.1/dns-query
    - https://8.8.8.8/dns-query
  nameserver-policy:
    "geosite:cn,private":
      - https://223.5.5.5/dns-query
      - https://1.12.12.12/dns-query
  proxy-server-nameserver:
    - https://223.5.5.5/dns-query
    - https://1.12.12.12/dns-query
  direct-nameserver:
    - https://223.5.5.5/dns-query
    - https://1.12.12.12/dns-query
`

// 仅给默认的自动选择组补充过滤，保留用户在配置文件中指定的过滤条件。
func excludeSSFromAuto(rules string) string {
	const header = "  - name: 自动选择\n    type: url-test\n"
	before, after, found := strings.Cut(rules, header)
	if !found {
		return rules
	}
	group, _, _ := strings.Cut(after, "\n  - ")
	if strings.Contains(group, "exclude-filter:") {
		return rules
	}
	return before + header + "    exclude-filter: \"-SS(-IPv6)?$\"\n" + after
}

func subClash(st *State, path string) (string, error) {
	rules, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		rules = defaultClashRules
	} else if err != nil {
		return "", err
	}
	if len(strings.TrimSpace(string(rules))) == 0 {
		return "", fmt.Errorf("%s 为空，请填写 Clash 分组和规则", path)
	}
	ns := buildNodes(st)
	var b strings.Builder
	b.WriteString(clashHead)
	b.WriteString("proxies:\n")
	for _, n := range ns {
		b.WriteString(n.clash)
	}
	b.WriteString("\n")
	if st.SS != nil && (st.Reality != nil || st.AnyTLS != nil || st.WS != nil || st.Hy2 != nil) {
		b.WriteString(excludeSSFromAuto(string(rules)))
	} else {
		b.Write(rules)
	}
	return b.String(), nil
}

func subBase(st *State) string {
	if st.Token == "" {
		return ""
	}
	if st.WS != nil {
		return "https://" + st.WS.Host + "/" + st.Token
	}
	if st.Reality != nil && st.TLS != nil {
		h := st.TLS.Host
		if st.Reality.PubPort != 443 {
			h += ":" + strconv.Itoa(st.Reality.PubPort)
		}
		return "https://" + h + "/" + st.Token
	}
	return ""
}
