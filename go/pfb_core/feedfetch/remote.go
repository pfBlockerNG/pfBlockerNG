package feedfetch

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"strings"
	"time"
)

var errTooLarge = errors.New("download_too_large")

// fetchHTTP is the former PHP pfb_download()'s cURL path: the connection is pinned to the vetted address, redirects are followed by
// hand with every hop re-vetted and re-pinned (at most maxRedirects), credentials and the request's headers reach the
// feed's origin only (scheme, host and port: #1919, #1953, #4983) or the same host's move from http to https, and each hop
// gets three attempts with the body reset between them. Only the final hop's body is kept in dst.
func (f *Fetcher) fetchHTTP(ctx context.Context, src *source, req Request, dst string, cond *validators) transfer {
	out, err := os.Create(dst)
	if err != nil {
		return transfer{reason: "download file could not be created"}
	}
	defer out.Close()

	var pin netip.Addr
	if !f.NoFilter {
		var reason string
		if pin, _, reason = f.vet(ctx, src.host); reason != "" {
			return transfer{reason: reason}
		}
	}
	extra := parseHeaders(req.Headers)
	var offOrigin [][2]string
	if cond != nil {
		if cond.etag != "" {
			extra = append([][2]string{{"If-None-Match", cond.etag}}, extra...)
			offOrigin = append([][2]string{{"If-None-Match", cond.etag}}, offOrigin...)
		} else if !cond.lastMod.IsZero() {
			ims := [2]string{"If-Modified-Since", cond.lastMod.UTC().Format(http.TimeFormat)}
			extra, offOrigin = append([][2]string{ims}, extra...), append([][2]string{ims}, offOrigin...)
		}
	}

	var t transfer
	current, scheme, host, port := src.path, src.scheme, src.host, src.port
	chains := 0
	flex := false
	secure := false // a hop was https: no later http hop gets the credentials back
	for hop := 0; ; hop++ {
		secure = secure || scheme == "https"
		upgraded := src.scheme == "http" && src.port == 80 && scheme == "https" && port == 443
		onOrigin := strings.EqualFold(host, src.host) &&
			(upgraded || scheme == src.scheme && port == src.port && (scheme == "https" || !secure))
		headers := extra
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
			resp, lastErr = f.attempt(ctx, req, withUser(current, src, f.NoFilter && onOrigin), pin, flex, onOrigin, headers, out)
			if lastErr == nil {
				break
			}
			if errors.Is(lastErr, errTooLarge) {
				return transfer{reason: "download_too_large"}
			}
			if attempt == 1 && req.Flex && tlsFailure(lastErr) {
				flex = true
				continue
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
			current, scheme, host, port, pin, hop = src.path, src.scheme, src.host, src.port, netip.Addr{}, -1
			secure = false
			continue
		}
		target, next, nextPin, reason := f.redirectTarget(ctx, location, current)
		if reason != "" {
			return transfer{status: t.status, reason: reason}
		}
		current, scheme, host, port, pin = target, next.scheme, next.host, next.portNum(), nextPin
	}
}

// attempt makes one request and, for a final answer, copies its body to out under the ceiling.
func (f *Fetcher) attempt(ctx context.Context, req Request, target string, pin netip.Addr, flex,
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
		r.Header.Add(h[0], h[1])
		hasAuth = hasAuth || strings.EqualFold(h[0], "Authorization")
	}
	if onOrigin && !hasAuth && (req.Username != "" || req.Password != "") {
		r.SetBasicAuth(req.Username, req.Password)
	} else if u := r.URL.User; u != nil && !hasAuth && req.Username == "" && req.Password == "" {
		// cURL sends a URL's userinfo as Basic to that URL only (#3911); no other hop carries it.
		pw, _ := u.Password()
		r.SetBasicAuth(u.Username(), pw)
	}

	tr := f.transport(req, pin, flex)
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

// transport dials host:port at the pinned address (SNI and Host stay the URL's), through the proxy when one is set,
// with a fresh connection per request and no Accept-Encoding offered (#2634: the digest is of the raw bytes).
func (f *Fetcher) transport(req Request, pin netip.Addr, flex bool) *http.Transport {
	dialer := &net.Dialer{Timeout: connectTimeout}
	if req.BindAddr.IsValid() {
		dialer.LocalAddr = &net.TCPAddr{IP: req.BindAddr.AsSlice()}
	}
	tlsConf := &tls.Config{RootCAs: f.RootCAs, MinVersion: tls.VersionTLS12}
	if flex {
		// Opt-in per feed, only after a failed verified attempt: pfb_download_fetch()'s Flex (pfblockerng.inc:22489-22496).
		tlsConf.InsecureSkipVerify, tlsConf.MinVersion = true, tls.VersionTLS10
	}
	tr := &http.Transport{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			// Only the feed's own host is ever dialled here, except the proxy, which is not pinned.
			if _, p, err := net.SplitHostPort(addr); err == nil && pin.IsValid() && f.Proxy == nil {
				addr = net.JoinHostPort(pin.String(), p)
			}
			return dialer.DialContext(ctx, network, addr)
		},
		TLSClientConfig:     tlsConf,
		TLSHandshakeTimeout: connectTimeout,
		DisableKeepAlives:   true,
		DisableCompression:  true,
		ForceAttemptHTTP2:   true,
	}
	if f.Proxy != nil {
		tr.Proxy = http.ProxyURL(f.Proxy)
		tr.RegisterProtocol("ftp", ftpViaProxy{proxy: f.Proxy, dialer: dialer})
	}
	return tr
}

// ftpViaProxy asks an HTTP proxy for an ftp URL as cURL does, which http.Transport will not: the absolute URL in a plain
// GET (no CONNECT), the proxy's credentials as Basic. The answer is read as any HTTP answer.
type ftpViaProxy struct {
	proxy  *url.URL
	dialer *net.Dialer
}

func (p ftpViaProxy) RoundTrip(r *http.Request) (*http.Response, error) {
	// This handler sends plain HTTP to the proxy; the caller refuses TLS and SOCKS proxy schemes before reaching it.
	addr := p.proxy.Host
	if p.proxy.Port() == "" {
		addr = net.JoinHostPort(p.proxy.Hostname(), "80")
	}
	c, err := p.dialer.DialContext(r.Context(), "tcp", addr)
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

// tlsFailure is what cURL reports as 35, 51 or 60: a failed handshake or certificate check.
func tlsFailure(err error) bool {
	var cert *tls.CertificateVerificationError
	var host x509.HostnameError
	var authority x509.UnknownAuthorityError
	var alert tls.AlertError
	var record tls.RecordHeaderError
	return errors.As(err, &cert) || errors.As(err, &host) || errors.As(err, &authority) ||
		errors.As(err, &alert) || errors.As(err, &record)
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
