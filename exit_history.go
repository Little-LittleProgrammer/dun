package main

import (
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

const exitHistoryPath = baseDir + "/exit-history.json"
const historyLimit = 200

type exitEvent struct {
	Time   time.Time `json:"time"`
	Name   string    `json:"name"`
	IP     string    `json:"ip,omitempty"`
	Family string    `json:"family,omitempty"`
	ASN    string    `json:"asn,omitempty"`
	Region string    `json:"region,omitempty"`
	From   string    `json:"switched_from,omitempty"`
}

// RIPEstat 的 network-info 可能给出多个起源 ASN。
func lookupASN(client *http.Client, ip string) string {
	addr, err := netip.ParseAddr(ip)
	if err != nil || !addr.IsGlobalUnicast() || addr.IsPrivate() {
		return ""
	}
	resp, err := client.Get("https://stat.ripe.net/data/network-info/data.json?resource=" + url.QueryEscape(ip))
	if err != nil {
		return ""
	}
	defer resp.Body.Close()
	var result struct{ Data struct{ ASNs []string } }
	if resp.StatusCode != http.StatusOK || json.NewDecoder(io.LimitReader(resp.Body, 32<<10)).Decode(&result) != nil {
		return ""
	}
	var numbers []string
	for _, value := range result.Data.ASNs {
		n, err := strconv.ParseUint(value, 10, 32)
		if err == nil && n > 0 {
			numbers = append(numbers, fmt.Sprintf("AS%d", n))
		}
	}
	slices.Sort(numbers)
	return strings.Join(numbers, ",")
}

func readExitHistory(path string) ([]exitEvent, error) {
	b, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var entries []exitEvent
	err = json.Unmarshal(b, &entries)
	return entries, err
}

func lastExit(entries []exitEvent, name string) exitEvent {
	for i := len(entries) - 1; i >= 0; i-- {
		if entries[i].Name == name && entries[i].IP != "" {
			return entries[i]
		}
	}
	return exitEvent{}
}

// 后台探测和手动测试可能同时完成，独立锁覆盖读取、去重和原子替换。
func appendExitEvent(path string, event exitEvent) error {
	lock, err := os.OpenFile(path+".lock", os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return err
	}
	defer lock.Close()
	if err = unix.Flock(int(lock.Fd()), unix.LOCK_EX); err != nil {
		return err
	}
	entries, err := readExitHistory(path)
	if err != nil {
		return err
	}
	prev := lastExit(entries, event.Name)
	if event.IP != "" && prev.IP == event.IP {
		if event.ASN == "" {
			event.ASN = prev.ASN
		}
		if event.Region == "" {
			event.Region = prev.Region
		}
		if event.From == "" && event.Region == prev.Region && event.ASN == prev.ASN {
			return nil
		}
	}
	entries = append(entries, event)
	if len(entries) > historyLimit {
		entries = entries[len(entries)-historyLimit:]
	}
	b, err := json.Marshal(entries)
	if err != nil {
		return err
	}
	return writeFileAtomic(path, b, 0600)
}

// 只保存出口信息。网络查询在文件锁外执行，失败不影响健康判断。
func recordExit(client *http.Client, name string, e exitInfo, from string, manual bool) string {
	event := exitEvent{Time: time.Now().UTC(), Name: name, IP: e.IP, Region: e.Loc, From: from}
	if addr, err := netip.ParseAddr(e.IP); err == nil {
		event.Family = "IPv6"
		if addr.Unmap().Is4() {
			event.Family = "IPv4"
		}
		entries, _ := readExitHistory(exitHistoryPath)
		prev := lastExit(entries, name)
		if !manual && prev.IP == event.IP && prev.Region == event.Region && prev.ASN != "" {
			event.ASN = prev.ASN
			if from == "" {
				return event.ASN
			}
		} else {
			event.ASN = lookupASN(client, e.IP)
		}
	} else if from == "" {
		return ""
	}
	if err := appendExitEvent(exitHistoryPath, event); err != nil {
		log.Printf("保存出口记录失败：%v", err)
	}
	return event.ASN
}

func showExitHistory() error {
	entries, err := readExitHistory(exitHistoryPath)
	if err != nil {
		return err
	}
	if len(entries) == 0 {
		info("暂无出口记录，可用 dun out test 手动检测")
		return nil
	}
	for _, e := range entries {
		action := "探测 " + e.Name
		if e.From != "" {
			action = "切换 " + e.From + " → " + e.Name
		}
		fmt.Printf("%s  %s  %s %s  %s  %s\n", e.Time.Local().Format("2006-01-02 15:04:05 MST"), action, e.Family, first(e.IP, "未知 IP"), first(e.ASN, "未知 ASN"), first(e.Region, "未知地区"))
	}
	return nil
}
