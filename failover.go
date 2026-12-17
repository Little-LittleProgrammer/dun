package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"slices"
	"time"
)

func (f *Failover) address() string { return fmt.Sprintf("127.0.0.1:%d", f.Port) }

// 通过本机控制器切换运行时模式，避免重启节点或改写用户的规则。
func (f *Failover) mode(set string) (string, error) {
	method := "GET"
	var body []byte
	if set != "" {
		method = "PATCH"
		body, _ = json.Marshal(map[string]string{"mode": set})
	}
	req, err := http.NewRequest(method, "http://"+f.address()+"/configs", bytes.NewReader(body))
	if err != nil {
		return "", err
	}
	req.Header.Set("Authorization", "Bearer "+f.Secret)
	req.Header.Set("Content-Type", "application/json")
	c := http.Client{Timeout: 3 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := c.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		return "", fmt.Errorf("本机控制器返回 HTTP %d", resp.StatusCode)
	}
	if set != "" {
		return f.mode("")
	}
	var status struct{ Mode string }
	if err = json.NewDecoder(resp.Body).Decode(&status); err != nil {
		return "", err
	}
	if status.Mode != "primary" && status.Mode != "backup" {
		return "", fmt.Errorf("未知模式 %q", status.Mode)
	}
	return status.Mode, nil
}

// 没有参与切换的规则时，sing-box 不会注册 backup 模式。
func (st *State) activeFailover() *Failover {
	f := st.Failover
	if f == nil || !validTarget(st, f.Primary) || !validTarget(st, f.Backup) {
		return nil
	}
	if finalOut(st) == f.Primary {
		return f
	}
	for _, r := range st.Rules {
		if !r.Pin && r.Out == f.Primary && len(r.Items) > 0 {
			return f
		}
	}
	return nil
}

func (st *State) nativeFamilies() []string {
	var families []string
	if st.IP4 != "" {
		families = append(families, "direct:4")
	}
	if st.IP6 != "" {
		families = append(families, "direct:6")
	}
	return families
}

func configureFailover(st *State, primary, backup string) error {
	if primary == "off" && backup == "" {
		st.Failover = nil
	} else {
		w := warpOut(st)
		if w == nil {
			return fmt.Errorf("请先添加 WARP")
		}
		native := primary
		if primary == w.Name {
			native = backup
		} else if backup != w.Name {
			return fmt.Errorf("主备出口中必须有一个是 %s", w.Name)
		}
		if !slices.Contains(st.nativeFamilies(), native) {
			return fmt.Errorf("%s 不可用，请选择本机已有的 direct:4 或 direct:6。地址变化后请先执行 dun syncip", native)
		}
		ensureTestPort(st)
		st.Failover = &Failover{Primary: primary, Backup: backup, Port: randPort(st), Secret: randHex(24)}
	}
	if !commit(st) {
		return fmt.Errorf("故障切换配置未生效")
	}
	return nil
}

func failoverMenu(st *State) {
	w := warpOut(st)
	if w == nil {
		warn("请先添加 WARP")
		return
	}
	families := st.nativeFamilies()
	var options []string
	for _, native := range families {
		options = append(options, w.Name+" 优先，备用 "+outLabel(native))
	}
	for _, native := range families {
		options = append(options, outLabel(native)+" 优先，备用 "+w.Name)
	}
	options = append(options, "关闭故障切换")
	i := choose(options, max(1, len(families)))
	if i < 0 {
		return
	}
	primary, backup := "off", ""
	if i < len(families) {
		primary, backup = w.Name, families[i]
	} else if i < len(options)-1 {
		primary, backup = families[i-len(families)], w.Name
	}
	if err := configureFailover(st, primary, backup); err != nil {
		warn("%v", err)
	}
}

type healthWindow struct {
	failures, successes int
	changed             time.Time
}

func (h *healthWindow) next(now time.Time, mode string, primaryOK, backupOK bool) string {
	if primaryOK {
		h.successes++
		h.failures = 0
	} else {
		h.failures++
		h.successes = 0
	}
	if now.Sub(h.changed) < 15*time.Minute {
		return ""
	}
	if mode == "primary" && h.failures >= 3 && backupOK {
		return "backup"
	}
	if mode == "backup" && h.successes >= 3 {
		return "primary"
	}
	return ""
}

func failoverLoop(st *State) {
	f := st.Failover
	var h healthWindow
	time.Sleep(15 * time.Second)
	ticker := time.NewTicker(5 * time.Minute)
	defer ticker.Stop()
	for ; ; <-ticker.C {
		mode, err := f.mode("")
		if err != nil {
			log.Printf("故障切换暂缓：%v", err)
			h.failures, h.successes = 0, 0
			continue
		}
		w := warpOut(st)
		warpClient := probeClient(liveProxyURL(st, w.Name), "tcp", 12*time.Second)
		warp, err := traceClient(warpClient, traceURL)
		warpOK := err == nil && (warp.Warp == "on" || warp.Warp == "plus")
		native := f.Primary
		if native == w.Name {
			native = f.Backup
		}
		nativeClient := probeClient(nil, nativeNetwork(native), 12*time.Second)
		nativeInfo, err := traceClient(nativeClient, traceURL)
		primaryOK, backupOK := err == nil, warpOK
		if f.Primary == w.Name {
			primaryOK, backupOK = backupOK, primaryOK
		}
		if !primaryOK {
			log.Printf("主出口 %s 探测失败，备用 %s 可用=%v", f.Primary, f.Backup, backupOK)
		}
		next := h.next(time.Now(), mode, primaryOK, backupOK)
		var warpFrom, nativeFrom string
		if next != "" {
			if got, err := f.mode(next); err != nil {
				log.Printf("切换到 %s 失败：%v", next, err)
			} else if got != next {
				log.Printf("控制器未切换到 %s，当前 %s", next, got)
			} else {
				h = healthWindow{changed: time.Now()}
				from, to := f.Primary, f.Backup
				if next == "primary" {
					from, to = to, from
				}
				if to == w.Name {
					warpFrom = from
				} else {
					nativeFrom = from
				}
				log.Printf("故障切换：%s → %s", from, to)
			}
		}
		recordExit(warpClient, w.Name, warp, warpFrom, false)
		recordExit(nativeClient, native, nativeInfo, nativeFrom, false)
	}
}
