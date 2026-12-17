package main

import (
	"errors"
	"fmt"
	"net"
)

// 跨域名迁移和同步 IP 都需要按相反顺序撤销已经完成的步骤。
type rollback []func() error

func (r rollback) undo(cause error) error {
	for i := len(r) - 1; i >= 0; i-- {
		if err := r[i](); err != nil {
			cause = errors.Join(cause, fmt.Errorf("回滚失败：%w", err))
		}
	}
	return cause
}

func (c *CF) updateAddress(zone, id string, rec DNSRecord) error {
	return c.do("PATCH", "/zones/"+zone+"/dns_records/"+id, map[string]any{"type": rec.Type, "content": rec.Content, "proxied": rec.Proxied}, nil)
}

func syncAddress(c *CF, st *State, host string, id *string, proxied bool, undo *rollback) error {
	zid := st.Zone.ID
	records, err := c.DNSList(zid, host)
	if err != nil {
		return err
	}
	next := st.addressRecord(host, proxied)
	var owned *cfRecord
	for i := range records {
		r := &records[i]
		if r.Name != host || (r.Type != "A" && r.Type != "AAAA") {
			continue
		}
		if *id != "" && r.ID == *id {
			owned = r
			break
		}
		if r.Comment == "dun" && r.Content == next.Content && r.Proxied == proxied {
			if owned != nil {
				return fmt.Errorf("%s 存在多条 dun 解析，请核对", host)
			}
			owned = r
		}
	}
	if owned != nil {
		*id = owned.ID
		if owned.Content == next.Content && owned.Type == next.Type && owned.Proxied == proxied {
			return nil
		}
		if err = c.updateAddress(zid, owned.ID, next); err != nil {
			return err
		}
		*undo = append(*undo, func() error { return c.updateAddress(zid, owned.ID, owned.DNSRecord) })
		return nil
	}
	for _, r := range records {
		if r.Type == next.Type || r.Type == "CNAME" {
			return fmt.Errorf("%s 有其他 %s 记录，无法确认归属，请核对", host, r.Type)
		}
	}
	created, err := c.DNSCreate(zid, next)
	if err != nil {
		return err
	}
	if created == "" {
		return fmt.Errorf("%s 创建解析未返回记录 ID", host)
	}
	*id = created
	*undo = append(*undo, func() error { return c.DNSDelete(zid, created) })
	return nil
}

// 单独复制解析对象，避免第二条记录更新失败时污染当前菜单里的状态。
func syncAddresses(st *State, c *CF, save func(*State) error) error {
	next := *st
	var undo rollback
	if next.TLS != nil || next.WS != nil {
		if c == nil || next.Zone == nil {
			return errors.New("缺少 Cloudflare 凭据或域名")
		}
		if t := next.TLS; t != nil {
			tls := *t
			if err := syncAddress(c, &next, tls.Host, &tls.RecordID, false, &undo); err != nil {
				return undo.undo(err)
			}
			next.TLS = &tls
		}
		if w := next.WS; w != nil {
			ws := *w
			if err := syncAddress(c, &next, ws.Host, &ws.RecordID, true, &undo); err != nil {
				return undo.undo(err)
			}
			next.WS = &ws
		}
	}
	if err := save(&next); err != nil {
		return undo.undo(err)
	}
	*st = next
	return nil
}

func syncIP(st *State) error {
	v4, v6 := publicIPs()
	if v4 == "" && v6 == "" {
		return errors.New("公网 IP 检测失败，请检查网络")
	}
	next := *st
	if v4 == "" && st.IP4 != "" && !confirm("IPv4 探测失败，确认已移除 IPv4 并切换到 IPv6？", false) {
		v4 = st.IP4
	}
	if v6 == "" && st.IP6 != "" && !confirm("IPv6 探测失败，确认已移除 IPv6？", false) {
		v6 = st.IP6
	}
	next.IP4, next.IP6 = v4, v6
	if err := next.validateMode(); err != nil {
		return fmt.Errorf("当前 %s 订阅需要已移除的地址，请先执行 dun nodes auto，再执行 dun syncip", st.NodeMode)
	}
	info("公网 IPv4 %s，IPv6 %s", v4, v6)
	if v4 != st.IP4 {
		addrs, _ := net.InterfaceAddrs()
		next.PortMode = selectPortMode(&next, addrs)
		if next.PortMode != st.PortMode && st.hasMappedPorts() {
			warn("请在菜单 10 核对各协议的外网端口")
		}
	}
	var c *CF
	if next.TLS != nil || next.WS != nil {
		c = cfLogin()
	}
	if err := syncAddresses(&next, c, saveIPChange); err != nil {
		return fmt.Errorf("同步失败，可重试 dun syncip：%w", err)
	}
	*st = next
	ok("已核对公网 IP 和解析")
	if st.installed() {
		showLinks(st)
	}
	return nil
}
