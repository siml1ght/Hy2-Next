package hynext

import (
	"errors"
	"fmt"
	"math"
	"net"
	"net/url"
	"strconv"
	"strings"
)

// maxAllowedRateMbps prevents uint64 overflow when converting Mbps to bytes/sec (Mbps * 125000).
const maxAllowedRateMbps = math.MaxUint64 / 125_000

// URIScheme is the canonical share link scheme for Hy2-Next profiles.
const URIScheme = "hynext"

// ClientProfile is a portable, single-URI representation of a Hy2-Next client
// configuration suitable for share links, QR codes, and sing-box/NekoBox import.
type ClientProfile struct {
	Name         string
	ServerAddr   string
	PSK          string
	SNI          string
	Fingerprint  string
	Transport    string
	UDPPortRange string
	PoolSize     int
	Insecure     bool
	QUICObfs     bool
	QUICObfsPSK  string
	QUICObfsMode string
	QUICObfsV2   bool
	BurstSmear   bool
	SendHello    bool
	Mux          bool
	TLSDesync    bool
	MimicHop     bool
	MimicHopSet  bool
	MaxRateMbps  int
	HTTPURL      string
	HTTPPrefix   string
	HTTPToken    string
	HTTPStream   bool
	HTTPWindow   int
}

// ParseShareURI parses and validates a "hynext://<psk>@<host:port>?...#<name>" link.
func ParseShareURI(raw string) (*ClientProfile, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		// Never echo the raw URI in the error: it contains the PSK.
		return nil, errors.New("hynext: invalid share URI syntax")
	}
	if !strings.EqualFold(u.Scheme, URIScheme) {
		return nil, fmt.Errorf("hynext: unsupported URI scheme %q (want %q)", u.Scheme, URIScheme)
	}
	if u.Host == "" {
		return nil, errors.New("hynext: URI missing server host:port")
	}
	host, portStr, err := net.SplitHostPort(u.Host)
	if err != nil || host == "" {
		return nil, fmt.Errorf("hynext: URI host must be host:port (got %q)", u.Host)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return nil, fmt.Errorf("hynext: invalid URI port %q", portStr)
	}
	psk := ""
	if u.User != nil {
		psk = u.User.Username()
	}
	if psk == "" {
		return nil, errors.New("hynext: URI missing PSK")
	}

	q, err := url.ParseQuery(u.RawQuery)
	if err != nil {
		return nil, errors.New("hynext: invalid share URI query syntax")
	}
	for k, vals := range q {
		if len(vals) > 1 {
			return nil, fmt.Errorf("hynext: duplicate URI query parameter %q", k)
		}
	}
	getBool := func(key string, def bool) (bool, error) {
		vals, ok := q[key]
		if !ok {
			return def, nil
		}
		v, ok := parseBoolParamStrict(vals[0])
		if !ok {
			return false, fmt.Errorf("hynext: invalid boolean URI parameter %s=%q", key, vals[0])
		}
		return v, nil
	}
	insecureVal, err := getBool("insecure", false)
	if err != nil {
		return nil, err
	}
	obfsVal, err := getBool("obfs", true)
	if err != nil {
		return nil, err
	}
	obfsV2Val, err := getBool("obfs_v2", false)
	if err != nil {
		return nil, err
	}
	smearVal, err := getBool("smear", true)
	if err != nil {
		return nil, err
	}
	helloVal, err := getBool("hello", true)
	if err != nil {
		return nil, err
	}
	muxVal, err := getBool("mux", true)
	if err != nil {
		return nil, err
	}
	desyncVal, err := getBool("desync", true)
	if err != nil {
		return nil, err
	}
	mimicHopVal, err := getBool("mimic_hop", true)
	if err != nil {
		return nil, err
	}
	httpStreamVal, err := getBool("http_stream", true)
	if err != nil {
		return nil, err
	}
	p := &ClientProfile{
		Name:         u.Fragment,
		ServerAddr:   net.JoinHostPort(host, strconv.Itoa(port)),
		PSK:          psk,
		SNI:          q.Get("sni"),
		Fingerprint:  strings.ToLower(strings.TrimSpace(q.Get("fp"))),
		Transport:    strings.ToLower(strings.TrimSpace(q.Get("transport"))),
		UDPPortRange: strings.TrimSpace(q.Get("udp_range")),
		PoolSize:     2,
		Insecure:     insecureVal,
		QUICObfs:     obfsVal,
		QUICObfsPSK:  q.Get("obfs_psk"),
		QUICObfsMode: strings.ToLower(strings.TrimSpace(q.Get("obfs_mode"))),
		QUICObfsV2:   obfsV2Val,
		BurstSmear:   smearVal,
		SendHello:    helloVal,
		Mux:          muxVal,
		TLSDesync:    desyncVal,
		MimicHop:     mimicHopVal,
		MimicHopSet:  q.Has("mimic_hop"),
		MaxRateMbps:  180,
		HTTPURL:      strings.TrimSpace(q.Get("http_url")),
		HTTPPrefix:   strings.TrimSpace(q.Get("http_prefix")),
		HTTPToken:    q.Get("http_token"),
		HTTPStream:   httpStreamVal,
		HTTPWindow:   4,
	}
	if p.QUICObfsMode == "" {
		p.QUICObfsMode = string(ObfsModeRaw)
	}
	switch ObfsMode(p.QUICObfsMode) {
	case ObfsModeRaw, ObfsModeSTUN, ObfsModeDTLS:
	default:
		return nil, fmt.Errorf("hynext: unsupported obfs_mode %q in URI", p.QUICObfsMode)
	}
	if rawRate := strings.TrimSpace(q.Get("max_rate")); rawRate != "" {
		r, err := strconv.Atoi(rawRate)
		if err != nil || r <= 0 || uint64(r) > maxAllowedRateMbps {
			return nil, fmt.Errorf("hynext: invalid URI max_rate %q", rawRate)
		}
		p.MaxRateMbps = r
	}
	if p.SNI == "" {
		p.SNI = host
	}
	if p.Fingerprint == "" {
		p.Fingerprint = "auto"
	}
	switch p.Fingerprint {
	case "auto", "chrome", "firefox", "go":
	default:
		return nil, fmt.Errorf("hynext: unsupported fp %q in URI", p.Fingerprint)
	}
	if p.Transport == "" {
		p.Transport = "auto"
	}
	switch p.Transport {
	case "auto", "quic", "tcp", "http":
	default:
		return nil, fmt.Errorf("hynext: unsupported transport %q in URI", p.Transport)
	}
	if rawWin := strings.TrimSpace(q.Get("http_window")); rawWin != "" {
		w, err := strconv.Atoi(rawWin)
		if err != nil || w < 0 || w > httpAssetMaxUploadWindow {
			return nil, fmt.Errorf("hynext: URI http_window %q out of range [0, %d]", rawWin, httpAssetMaxUploadWindow)
		}
		p.HTTPWindow = w
	}
	if p.Transport == "http" && p.HTTPURL == "" {
		return nil, errors.New("hynext: transport=http requires http_url in URI")
	}
	if p.HTTPURL != "" {
		hu, err := url.Parse(p.HTTPURL)
		if err != nil || (hu.Scheme != "http" && hu.Scheme != "https") || hu.Host == "" {
			return nil, fmt.Errorf("hynext: invalid http_url %q in URI", p.HTTPURL)
		}
	}
	if rawPool := strings.TrimSpace(q.Get("pool")); rawPool != "" {
		n, err := strconv.Atoi(rawPool)
		if err != nil || n < 1 || n > 8 {
			return nil, fmt.Errorf("hynext: URI pool %q out of range [1, 8]", rawPool)
		}
		p.PoolSize = n
	}
	if p.UDPPortRange != "" {
		if _, err := ParsePortRange(p.UDPPortRange); err != nil {
			return nil, err
		}
	}
	return p, nil
}

// Validate checks that p can be encoded and re-imported cleanly by ParseShareURI.
func (p *ClientProfile) Validate() error {
	if p == nil {
		return errors.New("hynext: nil ClientProfile")
	}
	if p.ServerAddr == "" || p.PSK == "" {
		return errors.New("hynext: ServerAddr and PSK are required")
	}
	host, portStr, err := net.SplitHostPort(p.ServerAddr)
	if err != nil || host == "" {
		return fmt.Errorf("hynext: ServerAddr must be host:port: %w", err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 || strconv.Itoa(port) != portStr {
		return fmt.Errorf("hynext: invalid URI port %q", portStr)
	}
	for i := 0; i < len(host); i++ {
		c := host[i]
		if c <= 0x20 || c == 0x7f || c == '/' || c == '?' || c == '#' || c == '@' || c == '%' {
			return fmt.Errorf("hynext: invalid URI host %q", host)
		}
	}
	if strings.HasPrefix(p.ServerAddr, "[") && net.ParseIP(host) == nil {
		return fmt.Errorf("hynext: bracketed host must be an IP literal (got %q)", host)
	}
	canonAddr := net.JoinHostPort(host, strconv.Itoa(port))
	if u, err := url.Parse(URIScheme + "://u@" + canonAddr); err != nil || u.Host != canonAddr {
		return fmt.Errorf("hynext: invalid URI ServerAddr %q", p.ServerAddr)
	}
	if mode := strings.ToLower(strings.TrimSpace(p.QUICObfsMode)); mode != "" {
		switch ObfsMode(mode) {
		case ObfsModeRaw, ObfsModeSTUN, ObfsModeDTLS:
		default:
			return fmt.Errorf("hynext: unsupported obfs_mode %q in URI", p.QUICObfsMode)
		}
	}
	if fp := strings.ToLower(strings.TrimSpace(p.Fingerprint)); fp != "" {
		switch fp {
		case "auto", "chrome", "firefox", "go":
		default:
			return fmt.Errorf("hynext: unsupported fp %q in URI", p.Fingerprint)
		}
	}
	if tr := strings.ToLower(strings.TrimSpace(p.Transport)); tr != "" {
		switch tr {
		case "auto", "quic", "tcp", "http":
		default:
			return fmt.Errorf("hynext: unsupported transport %q in URI", p.Transport)
		}
		if tr == "http" && strings.TrimSpace(p.HTTPURL) == "" {
			return errors.New("hynext: transport=http requires HTTPURL")
		}
	}
	if p.HTTPWindow < 0 || p.HTTPWindow > httpAssetMaxUploadWindow {
		return fmt.Errorf("hynext: URI http_window %d out of range [0, %d]", p.HTTPWindow, httpAssetMaxUploadWindow)
	}
	if rawHTTPURL := strings.TrimSpace(p.HTTPURL); rawHTTPURL != "" {
		hu, err := url.Parse(rawHTTPURL)
		if err != nil || (hu.Scheme != "http" && hu.Scheme != "https") || hu.Host == "" {
			return fmt.Errorf("hynext: invalid http_url %q in URI", p.HTTPURL)
		}
	}
	if p.PoolSize != 0 && (p.PoolSize < 1 || p.PoolSize > 8) {
		return fmt.Errorf("hynext: URI pool %d out of range [1, 8]", p.PoolSize)
	}
	if p.MaxRateMbps < 0 || uint64(p.MaxRateMbps) > maxAllowedRateMbps {
		return fmt.Errorf("hynext: invalid URI max_rate %d", p.MaxRateMbps)
	}
	if p.UDPPortRange != "" {
		if _, err := ParsePortRange(p.UDPPortRange); err != nil {
			return err
		}
	}
	return nil
}

// FormatShareURI encodes p into a canonical "hynext://..." share link.
func (p *ClientProfile) FormatShareURI() (string, error) {
	if err := p.Validate(); err != nil {
		return "", err
	}
	host, portStr, _ := net.SplitHostPort(p.ServerAddr)
	canonAddr := net.JoinHostPort(host, portStr)
	fp := strings.ToLower(strings.TrimSpace(p.Fingerprint))
	tr := strings.ToLower(strings.TrimSpace(p.Transport))
	mode := strings.ToLower(strings.TrimSpace(p.QUICObfsMode))
	udpRange := strings.TrimSpace(p.UDPPortRange)

	q := url.Values{}
	if p.SNI != "" {
		q.Set("sni", p.SNI)
	}
	if fp != "" && fp != "auto" {
		q.Set("fp", fp)
	}
	if tr != "" && tr != "auto" {
		q.Set("transport", tr)
	}
	if udpRange != "" {
		q.Set("udp_range", udpRange)
	}
	if p.PoolSize > 0 && p.PoolSize != 2 {
		q.Set("pool", strconv.Itoa(p.PoolSize))
	}
	if p.Insecure {
		q.Set("insecure", "1")
	}
	if !p.QUICObfs {
		q.Set("obfs", "0")
	}
	if p.QUICObfsPSK != "" {
		q.Set("obfs_psk", p.QUICObfsPSK)
	}
	if mode != "" && mode != string(ObfsModeRaw) {
		q.Set("obfs_mode", mode)
	}
	if p.QUICObfsV2 {
		q.Set("obfs_v2", "1")
	}
	if !p.BurstSmear {
		q.Set("smear", "0")
	}
	if !p.SendHello {
		q.Set("hello", "0")
	}
	if !p.Mux {
		q.Set("mux", "0")
	}
	if !p.TLSDesync {
		q.Set("desync", "0")
	}
	if !p.MimicHop {
		q.Set("mimic_hop", "0")
	} else if p.MimicHopSet {
		q.Set("mimic_hop", "1")
	}
	if p.HTTPURL != "" {
		q.Set("http_url", strings.TrimSpace(p.HTTPURL))
	}
	if p.HTTPPrefix != "" && p.HTTPPrefix != defaultHTTPAssetPrefix {
		q.Set("http_prefix", strings.TrimSpace(p.HTTPPrefix))
	}
	if p.HTTPToken != "" {
		q.Set("http_token", p.HTTPToken)
	}
	if tr == "http" || p.HTTPURL != "" {
		if !p.HTTPStream {
			q.Set("http_stream", "0")
		}
		if p.HTTPWindow != 4 {
			q.Set("http_window", strconv.Itoa(p.HTTPWindow))
		}
	}
	if p.MaxRateMbps > 0 && p.MaxRateMbps != 180 {
		q.Set("max_rate", strconv.Itoa(p.MaxRateMbps))
	}
	u := &url.URL{
		Scheme:   URIScheme,
		User:     url.User(p.PSK),
		Host:     canonAddr,
		RawQuery: q.Encode(),
		Fragment: p.Name,
	}
	return u.String(), nil
}

func parseBoolParamStrict(raw string) (bool, bool) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "1", "true", "yes", "on":
		return true, true
	case "0", "false", "no", "off":
		return false, true
	default:
		return false, false
	}
}
