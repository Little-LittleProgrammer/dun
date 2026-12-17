package main

import (
	_ "embed"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// 模板只用于首次创建文件。升级和后续操作都使用本机配置。
//
//go:embed presets.json
var defaultPresets []byte

//go:embed clash-rules.yaml
var defaultClashRules []byte

func initRoutingFiles(dir string) {
	for name, data := range map[string][]byte{
		"presets.json":     defaultPresets,
		"preset-pins.json": []byte("{}\n"),
		"clash-rules.yaml": defaultClashRules,
	} {
		path := filepath.Join(dir, name)
		if _, err := os.Stat(path); os.IsNotExist(err) {
			// 服务和管理命令可能同时启动，只发布尚不存在的文件。
			if err := publishFile(path, data, 0600, os.Link); err != nil && !os.IsExist(err) {
				warn("创建 %s 失败：%v", path, err)
			}
		}
	}
}

type preset struct {
	Key    string `json:"key"`
	Label  string `json:"label"`
	Items  string `json:"items"`
	parsed []string
}

type presetList []preset

var presetKey = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]*$`)

func (list presetList) byKey(key string) *preset {
	key = strings.ToLower(key)
	for i := range list {
		if list[i].Key == key {
			return &list[i]
		}
	}
	return nil
}

func readPresets(dir string) (presetList, map[string]bool, error) {
	path := filepath.Join(dir, "presets.json")
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, nil, err
	}
	var list presetList
	if err := json.Unmarshal(data, &list); err != nil {
		return nil, nil, fmt.Errorf("%s 格式错误：%w", path, err)
	}
	if list == nil {
		return nil, nil, fmt.Errorf("%s 应为 JSON 数组", path)
	}
	seen := make(map[string]bool)
	for i := range list {
		p := &list[i]
		if !presetKey.MatchString(p.Key) || seen[p.Key] || strings.TrimSpace(p.Label) == "" {
			return nil, nil, fmt.Errorf("%s 第 %d 项的 key 无效、重复或 label 为空", path, i+1)
		}
		seen[p.Key] = true
		items, warnings, err := parseItems(p.Items)
		if err != nil {
			return nil, nil, fmt.Errorf("%s 预设 %s：%w", path, p.Key, err)
		}
		if len(warnings) > 0 {
			return nil, nil, fmt.Errorf("%s 预设 %s：%s", path, p.Key, strings.Join(warnings, "，"))
		}
		p.parsed = itemStrings(items)
	}
	pins, err := readPresetPins(filepath.Join(dir, "preset-pins.json"))
	if err != nil {
		return nil, nil, err
	}
	for key := range pins {
		if !seen[key] {
			warn("preset-pins.json 中的 %q 没有对应预设，已忽略", key)
		}
	}
	return list, pins, nil
}

func (p preset) rule(out string, pins map[string]bool) *Rule {
	label, _, _ := strings.Cut(p.Label, "：")
	return &Rule{Out: out, Items: p.parsed, Label: label, Pin: pins[p.Key]}
}
