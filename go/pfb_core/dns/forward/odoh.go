package forward

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/hpke"
	"crypto/sha256"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/pfBlockerNG/pfBlockerNG/go/internal/dnslisten"
)

const (
	odohMediaType   = "application/oblivious-dns-message"
	odohConfigPath  = "/.well-known/odohconfigs"
	odohQueryPath   = "/dns-query"
	odohKeyLifetime = time.Hour
	odohRefreshGap  = 30 * time.Second

	odohVersion    = 1
	odohKEM        = 0x0020 // DHKEM(X25519, HKDF-SHA256)
	odohKDF        = 1      // HKDF-SHA256
	odohAEAD       = 1      // AES-128-GCM
	odohQuery      = 1
	odohResponse   = 2
	odohKeySize    = 16
	odohNonceSize  = 12
	odohEncapSize  = 32
	odohWireVector = 65535
	odohMaxQuery   = odohWireVector - 4 - odohEncapSize - 16 // two length fields, encapsulation and GCM tag
)

var errODoHKeyMismatch = errors.New("ODoH response could not be decrypted with the current configuration")
var proxyStatusString = regexp.MustCompile(`"(?:[^"\\]|\\.)*"`)

type odohKey struct {
	public hpke.PublicKey
	id     []byte
}

type odohClient struct {
	targetURL string
	relayURL  string
	target    *http.Client
	relay     *http.Client
	now       func() time.Time
	timeout   time.Duration
	invalid   error

	mu         sync.Mutex
	key        *odohKey
	expires    time.Time
	retryAfter time.Time
	fetching   chan struct{}
}

func newODoH(u *upstream) *odohClient {
	relay, err := dnslisten.ODoHRelay(u.s.RelayURL)
	if err != nil {
		return &odohClient{invalid: err}
	}
	if u.s.Host == "" {
		return &odohClient{invalid: errors.New("ODoH requires a DNS server hostname")}
	}
	targetHost := u.s.Host
	if p := u.s.Addr.Port(); p != 0 && p != ODoH.defaultPort() {
		targetHost = net.JoinHostPort(targetHost, strconv.Itoa(int(p)))
	}
	values := url.Values{"targethost": {targetHost}, "targetpath": {odohQueryPath}}
	relay.RawQuery = values.Encode()
	relayIP, _ := netip.ParseAddr(relay.Hostname())
	relaySource := &upstream{s: Server{Host: relay.Hostname(), Addr: netip.AddrPortFrom(relayIP, 0)}, r: u.r}
	target := url.URL{Scheme: "https", Host: targetHost, Path: odohConfigPath}
	timeout := u.r.cfg.Timeout
	return &odohClient{
		targetURL: target.String(), relayURL: relay.String(), now: u.r.now, timeout: timeout,
		target: odohHTTP(u.s.Host, u.addresses, u.r.tls, timeout),
		relay:  odohHTTP(relay.Hostname(), relaySource.addresses, u.r.tls, timeout),
	}
}

// odohHTTP uses Core's bootstrap addresses while TLS authenticates the configured hostname.
func odohHTTP(host string, addresses func(context.Context) []netip.Addr, base *tls.Config, timeout time.Duration) *http.Client {
	conf := base.Clone()
	conf.ServerName = host
	conf.InsecureSkipVerify = false
	d := &net.Dialer{Timeout: timeout}
	return &http.Client{
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Transport: &http.Transport{
			TLSClientConfig: conf, ForceAttemptHTTP2: true, TLSHandshakeTimeout: timeout,
			MaxIdleConnsPerHost: 4, IdleConnTimeout: 90 * time.Second,
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				_, port, err := net.SplitHostPort(addr)
				if err != nil {
					return nil, err
				}
				err = errors.New("the bootstrap servers did not resolve the hostname")
				for _, ip := range addresses(ctx) {
					var conn net.Conn
					conn, err = d.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
					if err == nil {
						return conn, nil
					}
				}
				return nil, err
			},
		},
	}
}

func (c *odohClient) close() {
	if c.target != nil {
		c.target.CloseIdleConnections()
		c.relay.CloseIdleConnections()
	}
}

func (c *odohClient) exchange(ctx context.Context, wire []byte) ([]byte, error) {
	if c.invalid != nil {
		return nil, c.invalid
	}
	if len(wire) < 12 || len(wire) > odohMaxQuery {
		return nil, errors.New("DNS query does not fit an ODoH message")
	}
	ctx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()
	key, err := c.currentKey(ctx, nil)
	if err != nil {
		return nil, err
	}
	ans, err := c.send(ctx, key, wire)
	if errors.Is(err, errODoHKeyMismatch) {
		key, err = c.currentKey(ctx, key)
		if err == nil {
			ans, err = c.send(ctx, key, wire)
		}
	}
	return ans, err
}

// currentKey serializes configuration fetches. Other lookups can stop waiting with their own context.
func (c *odohClient) currentKey(ctx context.Context, rejected *odohKey) (*odohKey, error) {
	for ctx.Err() == nil {
		c.mu.Lock()
		now := c.now()
		if key := c.key; key != nil && key != rejected && now.Before(c.expires) {
			c.mu.Unlock()
			return key, nil
		}
		if wait := c.fetching; wait != nil {
			c.mu.Unlock()
			select {
			case <-wait:
			case <-ctx.Done():
			}
			continue
		}
		if now.Before(c.retryAfter) {
			c.mu.Unlock()
			return nil, errors.New("ODoH key configuration: refresh is temporarily limited")
		}
		refresh := c.key != nil || rejected != nil
		c.fetching = make(chan struct{})
		c.mu.Unlock()

		key, err := c.fetchKey(ctx)
		c.mu.Lock()
		if !errors.Is(ctx.Err(), context.Canceled) {
			now = c.now()
			c.key, c.expires = key, now.Add(odohKeyLifetime)
			if refresh || err != nil {
				c.retryAfter = now.Add(odohRefreshGap)
			}
		}
		close(c.fetching)
		c.fetching = nil
		c.mu.Unlock()
		return key, err
	}
	return nil, ctx.Err()
}

func (c *odohClient) fetchKey(ctx context.Context) (*odohKey, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.targetURL, nil)
	if err != nil {
		return nil, fmt.Errorf("ODoH key configuration: %w", err)
	}
	req.Header.Set("Accept", "application/binary")
	resp, err := c.target.Do(req)
	if err != nil {
		return nil, fmt.Errorf("ODoH key configuration: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("ODoH key configuration: HTTP status %d", resp.StatusCode)
	}
	raw, err := odohRead(resp.Body, odohWireVector+2)
	if err != nil {
		return nil, fmt.Errorf("ODoH key configuration: %w", err)
	}
	return parseODoHKey(raw)
}

func parseODoHKey(data []byte) (*odohKey, error) {
	configs, ok := odohTakeVector(&data)
	if !ok || len(data) != 0 {
		return nil, errors.New("ODoH key configuration: invalid configuration list")
	}
	for len(configs) >= 2 {
		version := binary.BigEndian.Uint16(configs)
		configs = configs[2:]
		contents, ok := odohTakeVector(&configs)
		if !ok {
			break
		}
		if version != odohVersion || len(contents) < 8 || binary.BigEndian.Uint16(contents) != odohKEM ||
			binary.BigEndian.Uint16(contents[2:]) != odohKDF || binary.BigEndian.Uint16(contents[4:]) != odohAEAD {
			continue
		}
		keyData := contents[6:]
		wireKey, ok := odohTakeVector(&keyData)
		if !ok || len(keyData) != 0 {
			continue
		}
		public, err := hpke.DHKEM(ecdh.X25519()).NewPublicKey(wireKey)
		if err != nil {
			continue
		}
		id, err := hkdf.Key(sha256.New, contents, nil, "odoh key id", sha256.Size)
		if err != nil {
			return nil, fmt.Errorf("ODoH key configuration: %w", err)
		}
		return &odohKey{public, id}, nil
	}
	return nil, errors.New("ODoH key configuration: no supported public key")
}

func (c *odohClient) send(ctx context.Context, key *odohKey, wire []byte) ([]byte, error) {
	enc, sender, err := hpke.NewSender(key.public, hpke.HKDFSHA256(), hpke.AES128GCM(), []byte("odoh query"))
	if err != nil {
		return nil, fmt.Errorf("ODoH key configuration: %w", err)
	}
	plain := odohAppendVector(odohAppendVector(nil, wire), nil) // the upstream already padded the DNS message
	binary.BigEndian.PutUint16(plain[2:], 0)
	aad := odohAppendVector([]byte{odohQuery}, key.id)
	sealed, err := sender.Seal(aad, plain)
	if err != nil {
		return nil, err
	}
	data := odohAppendVector(aad, append(enc, sealed...))
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.relayURL, bytes.NewReader(data))
	if err != nil {
		return nil, fmt.Errorf("ODoH relay: %w", err)
	}
	req.Header.Set("Content-Type", odohMediaType)
	req.Header.Set("Accept", odohMediaType)
	req.Header.Set("Cache-Control", "no-store")
	resp, err := c.relay.Do(req)
	if err != nil {
		return nil, fmt.Errorf("ODoH relay: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		why := odohRelayError(resp)
		if resp.StatusCode == http.StatusUnauthorized {
			why = fmt.Errorf("%w: %w", why, errODoHKeyMismatch)
		}
		return nil, why
	}
	media, _, _ := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	if media != odohMediaType {
		return nil, errors.New("ODoH relay: unexpected response content type")
	}
	raw, err := odohRead(resp.Body, 1+2+odohKeySize+2+odohWireVector)
	if err != nil {
		return nil, fmt.Errorf("ODoH relay: %w", err)
	}
	return odohOpen(raw, plain, sender, wire)
}

// odohRelayError preserves target diagnostics when the relay sends them (RFC 9230, sections 4.1 and 4.3).
func odohRelayError(resp *http.Response) error {
	// Intermediaries append their own member. Neither error nor received-status is a quoted value.
	status := proxyStatusString.ReplaceAllString(strings.Join(resp.Header.Values("Proxy-Status"), ","), `""`)
	status = status[strings.LastIndexByte(status, ',')+1:]
	_, status, _ = strings.Cut(status, ";")
	var received, why string
	for param := range strings.SplitSeq(status, ";") {
		name, value, _ := strings.Cut(strings.TrimSpace(param), "=")
		switch name {
		case "received-status":
			received = value
		case "error":
			why = value
		}
	}
	if received == strconv.Itoa(resp.StatusCode) {
		return fmt.Errorf("ODoH relay reported DNS server: HTTP status %d", resp.StatusCode)
	}
	switch why {
	case "dns_error", "dns_timeout", "destination_not_found", "destination_unavailable", "connection_refused", "connection_timeout",
		"tls_protocol_error", "tls_certificate_error", "tls_alert_received":
		return fmt.Errorf("ODoH relay reported DNS server connection: %s (HTTP status %d)", why, resp.StatusCode)
	}
	return fmt.Errorf("ODoH relay: HTTP status %d", resp.StatusCode)
}

func odohOpen(data, queryPlain []byte, sender *hpke.Sender, wire []byte) ([]byte, error) {
	badMessage := errors.New("ODoH response: invalid message")
	if len(data) == 0 || data[0] != odohResponse {
		return nil, badMessage
	}
	fields := data[1:]
	nonce, ok := odohTakeVector(&fields)
	if !ok || len(nonce) != max(odohKeySize, odohNonceSize) {
		return nil, badMessage
	}
	aad := data[:len(data)-len(fields)]
	sealed, ok := odohTakeVector(&fields)
	if !ok || len(fields) != 0 {
		return nil, badMessage
	}
	secret, err := sender.Export("odoh response", odohKeySize)
	if err != nil {
		return nil, err
	}
	prk, err := hkdf.Extract(sha256.New, secret, odohAppendVector(queryPlain, nonce))
	if err != nil {
		return nil, err
	}
	key, err := hkdf.Expand(sha256.New, prk, "odoh key", odohKeySize)
	if err != nil {
		return nil, err
	}
	iv, err := hkdf.Expand(sha256.New, prk, "odoh nonce", odohNonceSize)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	plain, err := gcm.Open(nil, iv, sealed, aad)
	if err != nil {
		return nil, errODoHKeyMismatch
	}
	reply, ok := odohTakeVector(&plain)
	if !ok {
		return nil, badMessage
	}
	padding, ok := odohTakeVector(&plain)
	if !ok || len(plain) != 0 || slices.ContainsFunc(padding, func(b byte) bool { return b != 0 }) {
		return nil, badMessage
	}
	queryLength := int(binary.BigEndian.Uint16(queryPlain))
	if !matches(queryPlain[2:queryLength+2], reply) {
		return nil, errMismatch
	}
	copy(reply, wire[:2])
	return reply, nil
}

func odohTakeVector(data *[]byte) ([]byte, bool) {
	p := *data
	if len(p) < 2 {
		return nil, false
	}
	n := int(binary.BigEndian.Uint16(p))
	if n > len(p)-2 {
		return nil, false
	}
	*data = p[n+2:]
	return p[2 : n+2], true
}

func odohAppendVector(data, field []byte) []byte {
	return append(binary.BigEndian.AppendUint16(data, uint16(len(field))), field...)
}

func odohRead(body io.Reader, limit int64) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(body, limit+1))
	if err == nil && int64(len(data)) > limit {
		err = errors.New("message exceeds its maximum size")
	}
	return data, err
}
