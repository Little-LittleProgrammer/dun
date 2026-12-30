package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
)

const (
	baseDir        = "/etc/dun"
	statePath      = baseDir + "/state.json"
	presetPinsPath = baseDir + "/preset-pins.json"
	clashRulesPath = baseDir + "/clash-rules.yaml"
	cfPath         = baseDir + "/cf.json"
	sbBin          = baseDir + "/bin/sing-box"
	sbConf         = baseDir + "/sing-box.json"
	certDir        = baseDir + "/cert"
	certFile       = certDir + "/fullchain.pem"
	keyFile        = certDir + "/key.pem"
	acmeKeyPath    = baseDir + "/acme-account.key"
	linksPath      = baseDir + "/links.txt"
	customPath     = baseDir + "/cfip.txt"
	wetestPath     = baseDir + "/cfip-wetest.json"
	rulesDir       = baseDir + "/rules"
	selfPath       = "/usr/local/bin/dun"
	svcBox         = "dun-sb"
	svcWeb         = "dun"
	rulePrefix     = "dun ws "
	repo           = "Little-LittleProgrammer/dun"
)

type DNSRecord struct {
	Type    string `json:"type"`
	Name    string `json:"name"`
	Content string `json:"content"`
	Proxied bool   `json:"proxied"`
	TTL     int    `json:"ttl,omitempty"`
	Comment string `json:"comment,omitempty"`
}

type Zone struct {
	ID   string   `json:"id"`
	Name string   `json:"name"`
	NS   []string `json:"ns,omitempty"`
}

type TLSHost struct {
	Host     string      `json:"host"`
	CertName string      `json:"cert_name,omitempty"` // *.<随机>.<域名>，空 = 老版本的单域名证书
	RecordID string      `json:"record_id"`
	Backup   []DNSRecord `json:"backup,omitempty"`
}

type Reality struct {
	Port       int    `json:"port"`
	PubPort    int    `json:"pub_port"`
	Fallback   int    `json:"fallback"`
	UUID       string `json:"uuid"`
	PrivateKey string `json:"private_key"`
	PublicKey  string `json:"public_key"`
	ShortID    string `json:"short_id"`
}

type AnyTLS struct {
	Port     int      `json:"port"`
	PubPort  int      `json:"pub_port"`
	Password string   `json:"password"`
	Padding  []string `json:"padding,omitempty"` // 每台机器随机生成的填充方案
}

// 一律 gecko 混淆 + 端口跳跃，包长、端口段、跳跃间隔每台机器随机
type Hy2 struct {
	Port     int    `json:"port"` // UDP
	PubPort  int    `json:"pub_port"`
	Password string `json:"password"`
	Obfs     string `json:"obfs"` // gecko 密码
	MinPkt   int    `json:"min_pkt"`
	MaxPkt   int    `json:"max_pkt"`
	CMinPkt  int    `json:"cmin_pkt"` // 客户端用的另一组
	CMaxPkt  int    `json:"cmax_pkt"`
	HopStart int    `json:"hop_start,omitempty"`
	HopEnd   int    `json:"hop_end,omitempty"`
	HopSec   int    `json:"hop_sec"`
}

type WS struct {
	Host     string      `json:"host"`
	RecordID string      `json:"record_id"`
	Port     int         `json:"port"`
	PubPort  int         `json:"pub_port"`
	Inner    int         `json:"inner"`
	UUID     string      `json:"uuid"`
	Path     string      `json:"path"`
	Backup   []DNSRecord `json:"backup,omitempty"`
}

// 高级选项：Shadowsocks 2022，仅建议用于中转纯落地或懂线路的 IPv6 场景
type SS struct {
	Port     int    `json:"port"` // TCP + UDP
	PubPort  int    `json:"pub_port"`
	Method   string `json:"method"`
	Password string `json:"password"`
}

// Mode 为空是假登录页，proxy 是反代 URL
type Disguise struct {
	Mode string `json:"mode,omitempty"`
	URL  string `json:"url,omitempty"`
	Seed uint64 `json:"seed,omitempty"` // 伪装登录页的随机种子
}

// 零值就是默认：开 wetest、开内置域名、不要 IPv6
type CFIPOpt struct {
	NoWetest  bool `json:"no_wetest,omitempty"`
	NoDomains bool `json:"no_domains,omitempty"`
	V6        bool `json:"v6,omitempty"`
}

// 出站：WARP 或者导入的链接。Config 是 sing-box 的出站配置，WireGuard 放在 endpoints，都不带 tag
type Outbound struct {
	Name     string         `json:"name"`
	Kind     string         `json:"kind"`
	Server   string         `json:"server,omitempty"`
	Endpoint bool           `json:"endpoint,omitempty"`
	Config   map[string]any `json:"config"`
	Warp     *WarpAcct      `json:"warp,omitempty"`
}

type WarpAcct struct {
	ID      string `json:"id"`
	Token   string `json:"token"`
	Type    string `json:"type,omitempty"` // free / limited（WARP+）/ unlimited
	License string `json:"license,omitempty"`
	Peer4   string `json:"peer4,omitempty"` // 注册时分到的入口
	Peer6   string `json:"peer6,omitempty"`
}

// 分流规则：Items 是规范化后的条目，比如 geosite:openai、claude.ai、tiktok
type Rule struct {
	Pin   bool     `json:"pin,omitempty"` // 锁定所选出站，跳过主备切换
	Out   string   `json:"out"`           // 出站名；direct 直连，block 拦截
	Items []string `json:"items"`
	Label string   `json:"label,omitempty"` // 预设的名字，自己填的为空
}

type Failover struct {
	Primary string `json:"primary"`
	Backup  string `json:"backup"`
	Port    int    `json:"port"`
	Secret  string `json:"secret"`
}

type State struct {
	Failover  *Failover   `json:"failover,omitempty"`
	NodeMode  string      `json:"node_mode,omitempty"`
	IP4       string      `json:"ip4,omitempty"`
	IP6       string      `json:"ip6,omitempty"`
	PortMode  string      `json:"port_mode,omitempty"` // direct 或 mapped，旧版 nat 只反映地址是否一致
	Zone      *Zone       `json:"zone,omitempty"`
	TLS       *TLSHost    `json:"tls,omitempty"`
	Reality   *Reality    `json:"reality,omitempty"`
	AnyTLS    *AnyTLS     `json:"anytls,omitempty"`
	WS        *WS         `json:"ws,omitempty"`
	Hy2       *Hy2        `json:"hy2,omitempty"`
	SS        *SS         `json:"ss,omitempty"`
	Disguise  Disguise    `json:"disguise"`
	Token     string      `json:"token,omitempty"`
	CFIP      CFIPOpt     `json:"cfip"`
	Outbounds []*Outbound `json:"outbounds,omitempty"`
	Rules     []*Rule     `json:"rules,omitempty"`
	Final     string      `json:"final,omitempty"`     // 没匹配到规则的流量走哪，空 = 直连
	TestPort  int         `json:"test_port,omitempty"` // 本机测试出站用的入口
	TestPass  string      `json:"test_pass,omitempty"`
}

// 每次创建预设规则时读取，避免管理菜单用旧快照覆盖手动编辑的文件。
func readPresetPins(path string) (map[string]bool, error) {
	b, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return make(map[string]bool), nil
	}
	if err != nil {
		return nil, err
	}
	var values map[string]*bool
	if err := json.Unmarshal(b, &values); err != nil {
		return nil, fmt.Errorf("%s 格式错误：%w", path, err)
	}
	if values == nil {
		return nil, fmt.Errorf("%s 应为 JSON 对象", path)
	}
	pins := make(map[string]bool, len(values))
	for key, value := range values {
		if !presetKey.MatchString(key) || value == nil {
			return nil, fmt.Errorf("%s 的 %q 无效，请使用小写预设名和 true 或 false", path, key)
		}
		pins[key] = *value
	}
	return pins, nil
}

func writePresetPins(path string, pins map[string]bool) error {
	b, err := json.MarshalIndent(pins, "", "  ")
	if err != nil {
		return err
	}
	return writeFileAtomic(path, append(b, '\n'), 0600)
}

func loadState() *State {
	st := &State{}
	if b, err := os.ReadFile(statePath); err == nil {
		if err := json.Unmarshal(b, st); err != nil {
			die("状态文件 %s 损坏: %v", statePath, err)
		}
	}
	return st
}

func (s *State) save() {
	if err := s.persist(); err != nil {
		die("保存状态失败: %v", err)
	}
}

func (s *State) persist() error {
	b, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	return writeFileAtomic(statePath, b, 0600)
}

func (s *State) installed() bool {
	return s.Reality != nil || s.AnyTLS != nil || s.WS != nil || s.Hy2 != nil || s.SS != nil
}

// 节点域名和证书被谁用着
func (s *State) needTLS() bool { return s.Reality != nil || s.AnyTLS != nil || s.Hy2 != nil }

func writeFileAtomic(path string, data []byte, mode os.FileMode) error {
	return publishFile(path, data, mode, os.Rename)
}

func publishFile(path string, data []byte, mode os.FileMode, publish func(string, string) error) error {
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".dun-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if err = f.Chmod(mode); err == nil {
		_, err = f.Write(data)
	}
	closeErr := f.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	return publish(f.Name(), path)
}
