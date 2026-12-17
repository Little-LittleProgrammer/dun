package main

import (
	"bytes"
	"fmt"
	"io"
	"net/http"
	"os"
	"regexp"
	"time"
)

var googleDomain = regexp.MustCompile(`^\.?google\.[a-z]{2,4}(?:\.[a-z]{2})?$`)
var countryCode = regexp.MustCompile(`^[A-Z]{2}$`)
var youtubeRegion = regexp.MustCompile(`"(?:INNERTUBE_CONTEXT_GL|GL)"\s*:\s*"([A-Z]{2})"`)

func regionHint(c *http.Client, endpoint string, pattern *regexp.Regexp) string {
	resp, err := c.Get(endpoint)
	if err != nil {
		return "未知"
	}
	defer resp.Body.Close()
	// 同意页的跳转地址已包含地区，直接读取，避免跳转或发送 Cookie。
	if pattern == youtubeRegion && resp.StatusCode >= 300 && resp.StatusCode < 400 {
		loc, err := resp.Location()
		if err == nil && loc.Scheme == "https" && loc.Host == "consent.youtube.com" {
			if gl := loc.Query().Get("gl"); countryCode.MatchString(gl) {
				return gl
			}
		}
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Sprintf("未知 (HTTP %d)", resp.StatusCode)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return "未知"
	}
	m := pattern.FindStringSubmatch(string(bytes.TrimSpace(b)))
	if len(m) == 0 {
		return "未知"
	}
	return m[len(m)-1]
}

func diagnoseOut(st *State, name string) error {
	var client *http.Client
	if o := findOut(st, name); o != nil {
		px, stop, err := outProxy(st, o)
		if err != nil {
			return err
		}
		defer stop()
		client = probeClient(px, "tcp", 10*time.Second)
	} else if name == "direct:4" || name == "direct:6" || name == "direct" {
		client = probeClient(nil, nativeNetwork(name), 10*time.Second)
	} else {
		return fmt.Errorf("找不到出站 %s", name)
	}
	e, err := traceClient(client, traceURL)
	if err != nil {
		return err
	}
	asn := recordExit(client, name, e, "", true)
	ok("%s，%s", e, first(asn, "未知 ASN"))
	domain := regionHint(client, "https://www.google.com/searchdomaincheck?format=domain", googleDomain)
	region := regionHint(client, "https://www.youtube.com/", youtubeRegion)
	info("Google 搜索域名 %s，YouTube 地区 %s", domain, region)
	return nil
}

func testAll(st *State, names []string) bool {
	if len(names) == 0 {
		if st.IP4 != "" {
			names = append(names, "direct:4")
		}
		if st.IP6 != "" {
			names = append(names, "direct:6")
		}
		for _, o := range st.Outbounds {
			names = append(names, o.Name)
		}
	}
	good := true
	for _, name := range names {
		fmt.Fprintf(os.Stderr, "  %-12s ", outLabel(name))
		if err := diagnoseOut(st, name); err != nil {
			warn("检测失败：%v", err)
			good = false
		}
	}
	return good
}
