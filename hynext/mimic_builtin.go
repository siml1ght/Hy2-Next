package hynext

import (
	"embed"
	"fmt"
	"strings"
	"sync"
)

//go:embed testdata/https_stream.mimic.json testdata/http3_cdn.mimic.json testdata/webrtc_media.mimic.json
var builtinMimicFS embed.FS

var (
	builtinMimicOnce    sync.Once
	builtinMimicList    []*MimicProfile
	builtinMimicByName  map[string]*MimicProfile
	builtinMimicInitErr error
)

func initBuiltinMimics() {
	files := []struct {
		key  string
		path string
	}{
		{"https_stream", "testdata/https_stream.mimic.json"},
		{"http3_cdn", "testdata/http3_cdn.mimic.json"},
		{"webrtc_media", "testdata/webrtc_media.mimic.json"},
	}
	list := make([]*MimicProfile, 0, len(files))
	byName := make(map[string]*MimicProfile, len(files)*2)
	for _, f := range files {
		raw, err := builtinMimicFS.ReadFile(f.path)
		if err != nil {
			builtinMimicInitErr = fmt.Errorf("hynext: read embedded mimic %s: %w", f.path, err)
			return
		}
		p, err := ParseMimicProfile(raw)
		if err != nil {
			builtinMimicInitErr = fmt.Errorf("hynext: parse embedded mimic %s: %w", f.path, err)
			return
		}
		list = append(list, p)
		byName[f.key] = p
		byName[strings.ToLower(p.Name)] = p
	}
	builtinMimicList = list
	builtinMimicByName = byName
}

// BuiltinMimicProfiles returns the built-in traffic-mimicry profiles
// (https_stream, http3_cdn, webrtc_media) embedded in the binary so mobile and
// library consumers can run ProfileHopper without external JSON files.
func BuiltinMimicProfiles() []*MimicProfile {
	builtinMimicOnce.Do(initBuiltinMimics)
	if builtinMimicInitErr != nil {
		panic(builtinMimicInitErr)
	}
	out := make([]*MimicProfile, len(builtinMimicList))
	copy(out, builtinMimicList)
	return out
}

// BuiltinMimicProfile returns a single embedded mimic profile by name
// ("https_stream", "http3_cdn", or "webrtc_media").
func BuiltinMimicProfile(name string) (*MimicProfile, error) {
	builtinMimicOnce.Do(initBuiltinMimics)
	if builtinMimicInitErr != nil {
		return nil, builtinMimicInitErr
	}
	p, ok := builtinMimicByName[strings.ToLower(strings.TrimSpace(name))]
	if !ok {
		return nil, fmt.Errorf("hynext: unknown builtin mimic profile %q", name)
	}
	return p, nil
}
