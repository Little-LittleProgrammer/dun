package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	mrand "math/rand/v2"
	"net/http"
	"os"
	"runtime"
	"slices"
	"time"

	"golang.org/x/sys/unix"
)

var version = "dev"
var managementLock *os.File

func usage() {
	fmt.Printf(`dun %s：Reality 偷自己 / AnyTLS / CF WS 一键节点
  dun                          打开管理菜单
  dun install <reality|anytls|ws|all|hy2|ss>
  dun remove  <reality|anytls|ws|hy2|ss>
  dun links                    查看订阅和链接
  dun mihomo                   输出 mihomo / Clash 配置
  dun cfip                     立即刷新优选 IP
  dun restart|stop|start|log
  dun update                   更新 sing-box
  dun upgrade                  更新 dun 自己
  dun renew                    立即续期证书（平时会自动续）
  dun bbr                      开启 BBR
  dun nodes <auto|ipv4|ipv6|dual>   订阅和链接的入站地址模式
  dun syncip                   IP 变了以后同步解析
  dun rehost                   更换节点域名（证书一起换）
  dun uninstall                全部卸载，清理关联的 Cloudflare 资源并注销 WARP
  dun uninstall --local-only   删除本机 dun 服务、配置和证书，保留 Cloudflare 资源和 WARP 账号

出站分流（服务端）：
  dun warp [WARP+授权码]       添加 WARP 出站，已有就测一下
  dun out add <链接> [名字]    导入出站：vless/vmess/trojan/ss/hy2/tuic/anytls/wireguard/socks5/http 链接，
                               IP:端口:用户:密码，sing-box JSON，WireGuard 配置文件路径
  dun out ls|test [名字]|rm <名字>
  dun out history              查看出口变化和自动切换记录
  dun route failover <主出口> <备用出口> | off
  dun route pin <序号> on|off   锁定或解锁一条规则的出口
  dun route pin-default <预设名> on|off   仅影响以后添加的规则
  dun route set <序号> <出口>
  dun route add <出站|direct|direct:4|direct:6|prefer:4|prefer:6|block> <规则>
                               规则用逗号分隔，也可以填写 dun route presets 列出的预设名
  dun route ls|rm <序号>|presets
  dun route final <出站|direct>  没匹配到规则的流量走哪
`, version)
}

func download(u, dst string, mode os.FileMode) error {
	resp, err := (&http.Client{Timeout: 5 * time.Minute}).Get(u)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	f, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, mode)
	if err != nil {
		return err
	}
	_, err = io.Copy(f, resp.Body)
	f.Close()
	return err
}

// 把自己装到 /usr/local/bin/dun；先写临时文件再改名，正在运行的服务不受影响
func installSelf() {
	exe, err := os.Executable()
	if err != nil || exe == selfPath {
		return
	}
	src, err := os.Open(exe)
	if err != nil {
		return
	}
	defer src.Close()
	dst, err := os.OpenFile(selfPath+".new", os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0755)
	if err != nil {
		return
	}
	io.Copy(dst, src)
	dst.Close()
	os.Rename(selfPath+".new", selfPath)
}

func firstSetup() *State {
	os.MkdirAll(baseDir, 0700)
	os.Chmod(baseDir, 0700)
	ensureCA()
	installSelf()
	st := loadState()
	initRoutingFiles(baseDir)
	if !exists(sbBin) {
		sbInstall("")
	}
	if !servicesWritten() {
		writeServices()
	}
	if st.IP4 == "" && st.IP6 == "" {
		detectIP(st)
	}
	// 老版本装的 AnyTLS 用的是官方默认填充，补一份随机的
	if st.AnyTLS != nil && len(st.AnyTLS.Padding) == 0 {
		st.AnyTLS.Padding = randPadding()
		applyAll(st)
		ok("AnyTLS 已换成随机填充方案，密码不变")
	}
	if st.Disguise.Seed == 0 {
		st.Disguise.Seed = mrand.Uint64() | 1
		st.save()
		if st.installed() {
			svcDo("restart", svcWeb)
		}
	}
	// 升级 dun 以后配置格式可能变了，对不上就按新版本重新生成；检查不过就先用旧的，别把命令行卡死
	if cfg, n := sbConfig(st); n > 0 {
		want, _ := json.MarshalIndent(cfg, "", "  ")
		if cur, _ := os.ReadFile(sbConf); !bytes.Equal(cur, want) {
			if err := tryConfig(st); err != nil {
				warn("新配置用不了，先保持现在的：%v", err)
			} else {
				applyAll(st)
				ok("配置已按 dun %s 更新", version)
			}
		}
	}
	return st
}

func validateArgs(args []string) error {
	if len(args) == 0 {
		return nil
	}
	switch args[0] {
	case "uninstall":
		if len(args) != 1 && (len(args) != 2 || args[1] != "--local-only") {
			return fmt.Errorf("用法：dun uninstall [--local-only]")
		}
	case "nodes":
		if len(args) != 2 || !slices.Contains([]string{"auto", "ipv4", "ipv6", "dual"}, args[1]) {
			return fmt.Errorf("用法：dun nodes <auto|ipv4|ipv6|dual>")
		}
	}
	return nil
}

func main() {
	if err := validateArgs(os.Args[1:]); err != nil {
		die("%v", err)
	}
	args := append(os.Args[1:], "", "")
	switch args[0] {
	case "version", "-v", "--version":
		fmt.Println("dun", version)
		return
	case "help", "-h", "--help":
		usage()
		return
	case "serve":
		serve()
		return
	}
	if runtime.GOOS != "linux" {
		die("只支持 Linux")
	}
	if os.Geteuid() != 0 {
		die("请用 root 运行")
	}
	initTTY()
	detectOS()
	if initSys == "" {
		die("没找到 systemd 或 OpenRC，这个系统用不了")
	}
	// 管理进程持有菜单中的完整快照，禁止另一进程用过期状态覆盖它。
	if err := os.MkdirAll(baseDir, 0700); err != nil {
		die("创建配置目录失败：%v", err)
	}
	lock, err := os.Open(baseDir)
	if err != nil {
		die("打开配置目录失败：%v", err)
	}
	defer lock.Close()
	if err = unix.Flock(int(lock.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		die("配置目录加锁失败，请先关闭其他管理会话：%v", err)
	}
	managementLock = lock
	if args[0] == "uninstall" && args[1] == "--local-only" {
		if confirm("删除本机 dun、sing-box 服务和 /etc/dun 下的全部配置、证书及密钥？Cloudflare 资源和 WARP 账号将保留", false) {
			removeLocal()
		}
		return
	}
	st := firstSetup()
	switch args[0] {
	case "":
		menu(st)
	case "apply": // 升级后由 dun upgrade 调用，配置同步在 firstSetup 里已经做了
		if st.installed() {
			svcDo("restart", svcWeb)
		}
	case "install":
		switch args[1] {
		case "reality":
			installReality(st)
		case "anytls":
			installAnyTLS(st)
		case "ws":
			installWS(st)
		case "hy2":
			installHy2(st)
		case "ss":
			if !installSS(st) {
				return
			}
		case "all":
			installReality(st)
			installAnyTLS(st)
			installWS(st)
		default:
			usage()
			os.Exit(1)
		}
		showLinks(st)
	case "remove":
		oldSub := subBase(st)
		switch args[1] {
		case "reality":
			removeReality(st)
		case "anytls":
			removeAnyTLS(st)
		case "ws":
			removeWS(st)
		case "hy2":
			removeHy2(st)
		case "ss":
			removeSS(st)
		default:
			usage()
			os.Exit(1)
		}
		subMoved(st, oldSub)
	case "links":
		showLinks(st)
	case "mihomo":
		showMihomo(st)
	case "cfip":
		if n, err := refreshWetest(st); err != nil {
			die("刷新失败: %v", err)
		} else {
			ok("拉到 %d 个优选 IP", n)
		}
	case "restart", "stop", "start":
		for _, s := range activeSvcs() {
			svcDo(args[0], s)
		}
	case "log":
		svcLog(100, false)
	case "update":
		updateCore(st)
	case "upgrade":
		updateSelf()
	case "renew":
		if st.TLS == nil || st.Zone == nil {
			die("没有用到证书的协议")
		}
		info("重新申请 %s 的证书", st.TLS.Host)
		if err := issueCert(st, cfLogin()); err != nil {
			die("续期失败：%v", err)
		}
		if st.AnyTLS != nil {
			svcDo("restart", svcBox)
		}
		exp, _ := certExpiry()
		ok("证书已更新，到期时间 %s", exp.Local().Format("2006-01-02"))
	case "bbr":
		enableBBR()
	case "syncip":
		if err := syncIP(st); err != nil {
			die("%v", err)
		}
	case "nodes":
		if err := setNodeMode(st, args[1]); err != nil {
			die("%v", err)
		}
	case "rehost":
		changeNodeHost(st)
	case "uninstall":
		uninstallAll(st)
	case "warp":
		warpCmd(st, args[1:])
	case "out", "outbound":
		outCmd(st, args[1:])
	case "route", "rule":
		routeCmd(st, args[1:])
	default:
		usage()
		os.Exit(1)
	}
}
