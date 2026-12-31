package feedfetch

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"slices"
	"strings"
	"time"
)

// Both texts are the reasons of the failure.
var (
	errTooLarge     = errors.New("download_too_large")
	errNoBindFamily = errors.New("bind_address_family_missing") // the request has no source address of a family that the host has
)

// fetchHTTP is the former PHP pfb_download()'s cURL path: the connection is pinned to a vetted address, redirects are followed by
// hand with every hop re-vetted and re-pinned (at most maxRedirects), credentials and the request's headers reach the
// feed's origin only (scheme, host and port: #1919, #1953, #4983) or the same host's move from http to https, and each hop
// gets three attempts with the body reset between them. Only the final hop's body is kept in dst.
func (f *Fetcher) fetchHTTP(ctx context.Context, src *source, req Request, dst string, cond *validators) transfer {
	out, err := os.Create(dst)
	if err != nil {
		return transfer{reason: "download file could not be created"}
	}
	defer out.Close()

	var pins []netip.Addr
	if !f.NoFilter {
		var reason string
		if pins, _, reason = f.vet(ctx, src.host, src.own); reason != "" {
			return transfer{reason: reason}
		}
	}
	var offOrigin [][2]string // what every hop gets
	if cond != nil {
		if cond.etag != "" {
			offOrigin = [][2]string{{"If-None-Match", cond.etag}}
		} else if !cond.lastMod.IsZero() {
			offOrigin = [][2]string{{"If-Modified-Since", cond.lastMod.UTC().Format(http.TimeFormat)}}
		}
	}
	all := slices.Concat(offOrigin, parseHeaders(req.Headers))

	var t transfer
	current, scheme, host, port := src.path, src.scheme, src.host, src.port
	chains := 0
	secure := false // a hop was https: no later http hop gets the credentials back
	for hop := 0; ; hop++ {
		secure = secure || scheme == "https"
		upgraded := src.scheme == "http" && src.port == 80 && scheme == "https" && port == 443
		downgraded := secure && scheme == "http"
		onOrigin := strings.EqualFold(host, src.host) && (upgraded || scheme == src.scheme && port == src.port && !downgraded)
		headers := all
		if !onOrigin {
			headers = offOrigin
		}
		var resp *http.Response
		var lastErr error
		for attempt := 1; attempt <= attempts; attempt++ {
			if err := out.Truncate(0); err != nil {
				return transfer{reason: "download file could not be reset"}
			}
			out.Seek(0, io.SeekStart)
			resp, lastErr = f.attempt(ctx, req, withUser(current, src, f.NoFilter && onOrigin), pins, onOrigin, headers, out)
			if lastErr == nil {
				break
			}
			for _, final := range []error{errTooLarge, errNoBindFamily} {
				if errors.Is(lastErr, final) {
					return transfer{reason: final.Error()}
				}
			}
			if attempt < attempts {
				select {
				case <-time.After(f.retryDelay()):
				case <-ctx.Done():
				}
			}
		}
		if lastErr != nil {
			return transfer{reason: "curl_incomplete"}
		}
		t.status = resp.StatusCode
		if v := resp.Header.Get("ETag"); v != "" {
			t.etag = v
		}
		location := strings.TrimSpace(resp.Header.Get("Location"))
		if t.status < 300 || t.status >= 400 || location == "" {
			t.lastMod, _ = http.ParseTime(resp.Header.Get("Last-Modified"))
			return t
		}
		if hop >= maxRedirects {
			if !f.NoFilter {
				return transfer{status: t.status, reason: "too many redirects"}
			}
			// With the filter off cURL follows natively: error 47 fails the attempt, which is retried whole.
			if chains++; chains == attempts {
				return transfer{reason: "curl_incomplete"}
			}
			select {
			case <-time.After(f.retryDelay()):
			case <-ctx.Done():
			}
			current, scheme, host, port, pins, hop = src.path, src.scheme, src.host, src.port, nil, -1
			secure = false
			continue
		}
		target, next, nextPins, reason := f.redirectTarget(ctx, location, current)
		if reason != "" {
			return transfer{status: t.status, reason: reason}
		}
		current, scheme, host, port, pins = target, next.scheme, next.host, next.portNum(), nextPins
	}
}

// attempt makes one request and, for a final answer, copies its body to out under the ceiling.
func (f *Fetcher) attempt(ctx context.Context, req Request, target string, pins []netip.Addr,
	onOrigin bool, headers [][2]string, out *os.File) (*http.Response, error) {
	ctx, cancel := context.WithTimeout(ctx, req.timeout())
	defer cancel()
	r, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return nil, err
	}
	r.Header.Set("Accept", "*/*")
	if f.UserAgent != "" {
		r.Header.Set("User-Agent", f.UserAgent)
	}
	hasAuth := false
	for _, h := range headers {
		r.Header.Set(h[0], h[1]) // in place of the default Accept and User-Agent
		hasAuth = hasAuth || strings.EqualFold(h[0], "Authorization")
	}
	if onOrigin && !hasAuth && (req.Username != "" || req.Password != "") {
		r.SetBasicAuth(req.Username, req.Password)
	} else if u := r.URL.User; u != nil && !hasAuth && req.Username == "" && req.Password == "" {
		// cURL sends a URL's userinfo as Basic to that URL only (#3911); no other hop carries it.
		pw, _ := u.Password()
		r.SetBasicAuth(u.Username(), pw)
	}

	tr := f.transport(req, pins)
	defer tr.CloseIdleConnections()
	resp, err := tr.RoundTrip(r)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 && resp.StatusCode < 400 && resp.Header.Get("Location") != "" {
		return resp, nil // a redirect page's body is never kept
	}
	limit := req.maxBytes()
	if resp.ContentLength > limit {
		return nil, errTooLarge
	}
	n, err := io.Copy(out, io.LimitReader(resp.Body, limit+1))
	if n > limit {
		return nil, errTooLarge
	}
	if err != nil {
		return nil, err
	}
	return resp, nil
}

// dial connects to addr, at one of pins in place of its host when there are any, from req's source address of the family of the address it
// connects to. Without a source address of a family that the host has, it is errNoBindFamily and no connection.
func (f *Fetcher) dial(ctx context.Context, req Request, pins []netip.Addr, addr string) (net.Conn, error) {
	dialer := &net.Dialer{Timeout: connectTimeout}
	if pins == nil && !req.bound() {
		return dialer.DialContext(ctx, "tcp", addr)
	}
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	to := pins
	if pins == nil {
		if to = f.candidates(ctx, host); len(to) == 0 {
			return nil, errors.New("host did not resolve")
		}
	}
	err = errNoBindFamily
	for _, a := range to {
		from, ok := req.source(a)
		if !ok {
			continue
		}
		if from.IsValid() {
			dialer.LocalAddr = &net.TCPAddr{IP: from.AsSlice()}
		}
		var c net.Conn
		if c, err = dialer.DialContext(ctx, "tcp", net.JoinHostPort(a.String(), port)); err == nil || pins != nil {
			return c, err
		}
	}
	return nil, err
}

// transport dials host:port at the pinned address (SNI and Host stay the URL's), through the proxy when one is set,
// with a fresh connection per request and no Accept-Encoding offered (#2634: the digest is of the raw bytes).
func (f *Fetcher) transport(req Request, pins []netip.Addr) *http.Transport {
	if f.Proxy != nil {
		pins = nil // only the feed's own host is ever dialled here, except the proxy, which is not pinned
	}
	dial := func(ctx context.Context, _, addr string) (net.Conn, error) { return f.dial(ctx, req, pins, addr) }
	strict := &tls.Config{RootCAs: f.RootCAs, MinVersion: tls.VersionTLS12}
	tlsConf := strict.Clone()
	tlsConf.InsecureSkipVerify = req.SkipCertificateCheck
	if req.AllowOldTLS {
		tlsConf.MinVersion = tls.VersionTLS10
	}
	tr := &http.Transport{
		DialContext:         dial,
		TLSClientConfig:     tlsConf,
		TLSHandshakeTimeout: connectTimeout,
		DisableKeepAlives:   true,
		DisableCompression:  true,
		ForceAttemptHTTP2:   true,
	}
	if f.Proxy != nil {
		proxy := *f.Proxy
		if proxy.Scheme == "https" {
			// http.Transport would use the feed's TLS settings for the proxy too, which gets a login of its own: the connection to it is made here
			if proxy.Port() == "" {
				proxy.Host = net.JoinHostPort(proxy.Hostname(), "443")
			}
			proxy.Scheme = "http"
			tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
				c, err := dial(ctx, network, addr)
				if err != nil {
					return nil, err
				}
				ctx, cancel := context.WithTimeout(ctx, connectTimeout)
				defer cancel()
				named := strict.Clone()
				named.ServerName, _, _ = net.SplitHostPort(addr) // the proxy's host as http.Transport has it for DNS
				secure := tls.Client(c, named)
				if err := secure.HandshakeContext(ctx); err != nil {
					c.Close()
					return nil, err
				}
				return secure, nil
			}
		}
		tr.Proxy = http.ProxyURL(&proxy)
		tr.RegisterProtocol("ftp", ftpViaProxy{proxy: f.Proxy, dial: dial})
	}
	return tr
}

// ftpViaProxy asks an HTTP proxy for an ftp URL as cURL does, which http.Transport will not: the absolute URL in a plain
// GET (no CONNECT), the proxy's credentials as Basic. The answer is read as any HTTP answer.
type ftpViaProxy struct {
	proxy *url.URL
	dial  func(ctx context.Context, network, addr string) (net.Conn, error)
}

func (p ftpViaProxy) RoundTrip(r *http.Request) (*http.Response, error) {
	// This handler sends plain HTTP to the proxy; the caller refuses TLS and SOCKS proxy schemes before reaching it.
	addr := p.proxy.Host
	if p.proxy.Port() == "" {
		addr = net.JoinHostPort(p.proxy.Hostname(), "80")
	}
	c, err := p.dial(r.Context(), "tcp", addr)
	if err != nil {
		return nil, err
	}
	context.AfterFunc(r.Context(), func() { c.Close() }) // attempt cancels its context once the body is read
	r = r.Clone(r.Context())
	if u := p.proxy.User; u != nil {
		pw, _ := u.Password()
		r.Header.Set("Proxy-Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(u.Username()+":"+pw)))
	}
	if err := r.WriteProxy(c); err != nil {
		c.Close()
		return nil, err
	}
	resp, err := http.ReadResponse(bufio.NewReader(c), r)
	if err != nil {
		c.Close()
	}
	return resp, err
}

// withUser gives target the feed URL's userinfo when keep is set and target has none: with the filter off cURL follows
// natively and keeps it for the same origin (#3911).
func withUser(target string, src *source, keep bool) string {
	u, err := url.Parse(target)
	if !keep || src.url == nil || src.url.User == nil || err != nil || u.User != nil {
		return target
	}
	u.User = src.url.User
	return u.String()
}

// parseHeaders parses a request's "Name: value" headers.
func parseHeaders(raw []string) (headers [][2]string) {
	for _, h := range raw {
		name, value, ok := strings.Cut(h, ":")
		if !ok || strings.TrimSpace(name) == "" {
			continue
		}
		headers = append(headers, [2]string{strings.TrimSpace(name), strings.TrimSpace(value)})
	}
	return headers
}
