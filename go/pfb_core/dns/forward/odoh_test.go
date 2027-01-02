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
	"crypto/x509"
	"encoding/binary"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

func TestODoHIsAnExplicitEncryptedTransport(t *testing.T) {
	transport := Transport("odoh")
	if !transport.Encrypted() || transport.defaultPort() != 443 || !slices.Equal(transport.order(), []Transport{transport}) {
		t.Errorf("ODoH transport: encrypted=%t port=%d order=%v, want encrypted, HTTPS, and one transport",
			transport.Encrypted(), transport.defaultPort(), transport.order())
	}
	if slices.Contains(Auto.order(), transport) || slices.Contains(DoH.order(), transport) {
		t.Error("existing encrypted choices must not select a relay on their own")
	}
}

func odohTestVector(dst, body []byte) []byte {
	return append(binary.BigEndian.AppendUint16(dst, uint16(len(body))), body...)
}

// odohTestReply emulates the resolver behind the relay. It uses the Go recipient API and RFC 9230's response derivation.
func odohTestReply(request []byte, private hpke.PrivateKey, config []byte) ([]byte, error) {
	wantID, err := hkdf.Key(sha256.New, config, nil, "odoh key id", sha256.Size)
	if err != nil {
		return nil, err
	}
	const header = 3 + sha256.Size
	if len(request) < header+2+32 || request[0] != 1 || binary.BigEndian.Uint16(request[1:]) != sha256.Size ||
		!bytes.Equal(request[3:header], wantID) || int(binary.BigEndian.Uint16(request[header:])) != len(request)-header-2 {
		return nil, fmt.Errorf("invalid ODoH request envelope (%d bytes)", len(request))
	}
	sealed := request[header+2:]
	receiver, err := hpke.NewRecipient(sealed[:32], private, hpke.HKDFSHA256(), hpke.AES128GCM(), []byte("odoh query"))
	if err != nil {
		return nil, err
	}
	plain, err := receiver.Open(request[:header], sealed[32:])
	if err != nil {
		return nil, err
	}
	if len(plain) < 4 {
		return nil, fmt.Errorf("short plaintext: %d bytes", len(plain))
	}
	n := int(binary.BigEndian.Uint16(plain))
	if n < 12 || len(plain) != n+4 || binary.BigEndian.Uint16(plain[n+2:]) != 0 ||
		n%queryBlock != 0 || binary.BigEndian.Uint16(plain[2:]) != 0 {
		return nil, fmt.Errorf("invalid or unpadded ODoH DNS request (%d bytes)", n)
	}
	dns := reply(aRecord("192.0.2.44", 60), plain[2:n+2])
	if dns == nil {
		return nil, fmt.Errorf("cannot answer ODoH DNS request")
	}
	plaintext := odohTestVector(odohTestVector(nil, dns), nil)
	nonce := []byte("1234567890123456")
	secret, err := receiver.Export("odoh response", 16)
	if err != nil {
		return nil, err
	}
	prk, err := hkdf.Extract(sha256.New, secret, odohTestVector(plain, nonce))
	if err != nil {
		return nil, err
	}
	key, err := hkdf.Expand(sha256.New, prk, "odoh key", 16)
	if err != nil {
		return nil, err
	}
	iv, err := hkdf.Expand(sha256.New, prk, "odoh nonce", 12)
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
	aad := odohTestVector([]byte{2}, nonce)
	return odohTestVector(aad, gcm.Seal(nil, iv, plaintext, aad)), nil
}

func TestODoHQueriesUseTheRelayAndReuseTheAuthenticatedKey(t *testing.T) {
	const media = "application/oblivious-dns-message"
	for _, mode := range []string{"cache and expire", "refresh after bad ciphertext", "refresh after HTTP 401", "stop retrying a broken reply", "never follow redirects",
		"reject a mismatched target certificate", "HTTP 201", "relay reports target connection error", "relay forwards target status",
		"relay forwards repeated unauthorized"} {
		t.Run(mode, func(t *testing.T) {
			var keyFetches, relayQueries atomic.Int32
			private, err := hpke.DHKEM(ecdh.X25519()).GenerateKey()
			if err != nil {
				t.Fatal(err)
			}
			config := odohTestVector([]byte{0, 0x20, 0, 1, 0, 1}, private.PublicKey().Bytes())
			rotated, rotatedConfig := private, config
			if mode == "refresh after HTTP 401" {
				rotated, err = hpke.DHKEM(ecdh.X25519()).GenerateKey()
				if err != nil {
					t.Fatal(err)
				}
				rotatedConfig = odohTestVector([]byte{0, 0x20, 0, 1, 0, 1}, rotated.PublicKey().Bytes())
			}
			target := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				if req.Method != http.MethodGet || req.URL.Path != "/.well-known/odohconfigs" || req.URL.RawQuery != "" {
					t.Errorf("target saw %s %s, expected only a configuration GET", req.Method, req.URL)
					http.Error(w, "unexpected request", http.StatusBadRequest)
					return
				}
				keyConfig := config
				if keyFetches.Add(1) > 1 {
					keyConfig = rotatedConfig
				}
				w.Header().Set("Cache-Control", "no-store")
				_, _ = w.Write(odohTestVector(nil, odohTestVector([]byte{0, 1}, keyConfig)))
			}))
			t.Cleanup(target.Close)
			targetAddr := netip.MustParseAddrPort(strings.TrimPrefix(target.URL, "https://"))
			host := "example.com"
			relay := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				seq := relayQueries.Add(1)
				if req.Method != http.MethodPost || req.URL.Path != "/relay" || req.Header.Get("Content-Type") != media ||
					req.URL.Query().Get("targethost") != fmt.Sprintf("%s:%d", host, targetAddr.Port()) ||
					req.URL.Query().Get("targetpath") != "/dns-query" {
					t.Errorf("relay got %s %s with Content-Type %q, want encrypted query for %s", req.Method, req.URL, req.Header.Get("Content-Type"), host)
					http.Error(w, "unexpected relay request", http.StatusBadRequest)
					return
				}
				if mode == "never follow redirects" {
					http.Redirect(w, req, target.URL+"/dns-query", http.StatusTemporaryRedirect)
					return
				}
				if mode == "relay reports target connection error" {
					w.Header().Set("Proxy-Status", "relay.example; error=tls_protocol_error")
					w.WriteHeader(http.StatusBadGateway)
					return
				}
				if mode == "relay forwards target status" {
					w.Header().Set("Proxy-Status", `"edge relay"; next-hop=target.example:443; details="relay, edge"; received-status=503`)
					w.WriteHeader(http.StatusServiceUnavailable)
					return
				}
				if mode == "relay forwards repeated unauthorized" {
					w.Header().Set("Proxy-Status", "relay.example; received-status=401")
					w.WriteHeader(http.StatusUnauthorized)
					return
				}
				request, err := io.ReadAll(req.Body)
				if err != nil {
					t.Error(err)
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				if mode == "refresh after HTTP 401" && seq == 1 {
					w.Header().Set("Proxy-Status", "relay.example; received-status=401")
					w.WriteHeader(http.StatusUnauthorized)
					return
				}
				response, err := odohTestReply(request, rotated, rotatedConfig)
				if err != nil {
					t.Error(err)
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				if mode == "stop retrying a broken reply" || mode == "refresh after bad ciphertext" && seq == 1 {
					response[len(response)-1] ^= 1
				}
				w.Header().Set("Content-Type", media)
				if mode == "HTTP 201" {
					w.WriteHeader(http.StatusCreated)
				}
				_, _ = w.Write(response)
			}))
			t.Cleanup(relay.Close)
			if mode == "reject a mismatched target certificate" {
				host = "mismatch.invalid"
			}
			roots := x509.NewCertPool()
			roots.AddCert(target.Certificate())
			roots.AddCert(relay.Certificate())
			clock := newClock()
			servers := []Server{{Transport: ODoH, Addr: targetAddr, Host: host, RelayURL: relay.URL + "/relay"}}
			tlsConfig := &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}
			switch mode {
			case "HTTP 201", "relay reports target connection error", "relay forwards target status", "relay forwards repeated unauthorized":
				ctx, cancel := context.WithTimeout(t.Context(), watchdog)
				defer cancel()
				got := CheckServers(ctx, servers, nil, tlsConfig, watchdog)
				if len(got) != 1 || got[0].Host != host || len(got[0].Addresses) != 1 {
					t.Fatalf("check did not include pair: %+v", got)
				}
				check := got[0].Addresses[0]
				if check.Address != servers[0].RelayURL {
					t.Errorf("check address = %q, want relay %q", check.Address, servers[0].RelayURL)
				}
				switch mode {
				case "HTTP 201":
					if !check.Works {
						t.Errorf("check rejected an authenticated HTTP 201 reply: %+v", check)
					}
				case "relay reports target connection error":
					if check.Works || !strings.Contains(check.Reason, "DNS server connection: tls_protocol_error") {
						t.Errorf("check did not report the connection failure: %+v", check)
					}
				case "relay forwards target status":
					if check.Works || !strings.Contains(check.Reason, "DNS server: HTTP status 503") {
						t.Errorf("check did not identify the DNS server's HTTP status: %+v", check)
					}
				case "relay forwards repeated unauthorized":
					if check.Works || !strings.Contains(check.Reason, "DNS server: HTTP status 401") {
						t.Errorf("check did not identify the DNS server's HTTP 401: %+v", check)
					}
					if keyFetches.Load() != 2 || relayQueries.Load() != 2 {
						t.Errorf("expected only one refresh and retry: fetches %d, relay queries %d", keyFetches.Load(), relayQueries.Load())
					}
				}
				return
			}
			r := newRouter(t, Config{Servers: servers}, clock, Seams{TLS: tlsConfig})
			wire := query(t, "test.example.", dnsmessage.TypeA, false, false)
			exchange := func(success bool) {
				ctx, cancel := context.WithTimeout(context.Background(), watchdog)
				defer cancel()
				got := r.Exchange(ctx, wire, nil)
				if success && !matches(wire, got) || !success && got != nil {
					t.Errorf("response %x, want success=%t", got, success)
				}
			}
			var wantFetches, wantRelay int32
			switch mode {
			case "cache and expire":
				exchange(true)
				exchange(true)
				if got := keyFetches.Load(); got != 1 {
					t.Errorf("%d initial key fetches, want 1", got)
				}
				clock.advance(24 * time.Hour)
				exchange(true)
				wantFetches, wantRelay = 2, 3
			case "refresh after bad ciphertext", "refresh after HTTP 401":
				exchange(true)
				wantFetches, wantRelay = 2, 2
			case "stop retrying a broken reply":
				exchange(false)
				exchange(false)
				wantFetches, wantRelay = 2, 3
			case "never follow redirects":
				exchange(false)
				wantFetches, wantRelay = 1, 1
			case "reject a mismatched target certificate":
				exchange(false)
			}
			if got := keyFetches.Load(); got != wantFetches {
				t.Errorf("key requests = %d, want %d", got, wantFetches)
			}
			if got := relayQueries.Load(); got != wantRelay {
				t.Errorf("relay queries = %d, want %d", got, wantRelay)
			}
		})
	}
}
