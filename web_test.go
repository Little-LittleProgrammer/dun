package main

import (
	"bufio"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"io"
	"math/big"
	"net"
	"net/http"
	"testing"
	"time"
)

func testSelfSignedCert(t *testing.T) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "127.0.0.1"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

func TestServerTimeoutsConfigured(t *testing.T) {
	st := &State{
		Reality:  &Reality{Port: 443, Fallback: 43560},
		TLS:      &TLSHost{Host: "n.example.com"},
		WS:       &WS{Port: 2052, Inner: 2053, Path: "/ws"},
		Disguise: Disguise{Seed: 1},
	}
	rs := newRealityServer(st, &certHolder{})
	if rs.ReadHeaderTimeout <= 0 || rs.ReadTimeout <= 0 || rs.WriteTimeout <= 0 || rs.IdleTimeout <= 0 {
		t.Fatalf("Reality 伪装站超时未配齐: %+v", rs)
	}
	if rs.HTTP2 == nil || rs.HTTP2.SendPingTimeout <= 0 || rs.HTTP2.PingTimeout <= 0 || rs.HTTP2.WriteByteTimeout <= 0 {
		t.Fatalf("Reality 伪装站 HTTP2 超时未配齐: %+v", rs.HTTP2)
	}
	ws := newWSServer(st)
	if ws.ReadHeaderTimeout <= 0 || ws.IdleTimeout <= 0 {
		t.Fatalf("WS 端口超时未配齐: %+v", ws)
	}
	if ws.ReadTimeout != 0 || ws.WriteTimeout != 0 {
		t.Fatalf("WS 端口不应设 ReadTimeout/WriteTimeout，免得打断长连接: read=%v write=%v", ws.ReadTimeout, ws.WriteTimeout)
	}
}

func TestRealityFallbackReclaimsIdleConns(t *testing.T) {
	st := &State{
		Reality:  &Reality{Port: 443, Fallback: 0},
		TLS:      &TLSHost{Host: "127.0.0.1"},
		Disguise: Disguise{Seed: 7},
	}
	cert := testSelfSignedCert(t)
	srv := newRealityServer(st, &certHolder{})
	srv.TLSConfig = &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS12,
		NextProtos:   []string{"h2", "http/1.1"},
	}
	srv.ReadHeaderTimeout = 150 * time.Millisecond
	srv.ReadTimeout = 200 * time.Millisecond
	srv.WriteTimeout = 300 * time.Millisecond
	srv.IdleTimeout = 150 * time.Millisecond
	srv.HTTP2 = &http.HTTP2Config{
		SendPingTimeout:  150 * time.Millisecond,
		PingTimeout:      150 * time.Millisecond,
		WriteByteTimeout: 200 * time.Millisecond,
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	go srv.ServeTLS(ln, "", "")
	addr := ln.Addr().String()

	t.Run("HTTP/1.1 keep-alive 空闲自动断开", func(t *testing.T) {
		conn, err := tls.Dial("tcp", addr, &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"http/1.1"}})
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		if _, err := io.WriteString(conn, "GET /robots.txt HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: keep-alive\r\n\r\n"); err != nil {
			t.Fatal(err)
		}
		br := bufio.NewReader(conn)
		resp, err := http.ReadResponse(br, nil)
		if err != nil {
			t.Fatal(err)
		}
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()

		conn.SetReadDeadline(time.Now().Add(2 * time.Second))
		buf := make([]byte, 1)
		if _, err := br.Read(buf); err == nil {
			t.Fatal("预期服务端在 IdleTimeout 后关闭空闲 HTTP/1.1 连接")
		} else if ne, ok := err.(net.Error); ok && ne.Timeout() {
			t.Fatal("预期服务端在 IdleTimeout 后主动关闭空闲 HTTP/1.1 连接，但客户端超时仍未关")
		}
	})

	t.Run("TLS 握手后静默连接自动断开", func(t *testing.T) {
		conn, err := tls.Dial("tcp", addr, &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"http/1.1"}})
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		conn.SetReadDeadline(time.Now().Add(2 * time.Second))
		buf := make([]byte, 1)
		if _, err := conn.Read(buf); err == nil {
			t.Fatal("预期服务端在 ReadHeaderTimeout 后关闭静默连接")
		} else if ne, ok := err.(net.Error); ok && ne.Timeout() {
			t.Fatal("预期服务端在 ReadHeaderTimeout 后主动关闭静默连接，但客户端超时仍未关")
		}
	})

	t.Run("HTTP/2 握手后空闲连接自动断开", func(t *testing.T) {
		conn, err := tls.Dial("tcp", addr, &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"h2"}})
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		// 发 HTTP/2 client preface + 空 SETTINGS 帧，之后保持静默
		preface := "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
		emptySettings := []byte{0, 0, 0, 4, 0, 0, 0, 0, 0}
		if _, err := conn.Write(append([]byte(preface), emptySettings...)); err != nil {
			t.Fatal(err)
		}
		conn.SetReadDeadline(time.Now().Add(2 * time.Second))
		buf := make([]byte, 256)
		closed := false
		for {
			_, err := conn.Read(buf)
			if err != nil {
				if ne, ok := err.(net.Error); ok && ne.Timeout() {
					t.Fatal("预期服务端在 IdleTimeout 后关闭空闲 HTTP/2 连接，但超时未关")
				}
				closed = true
				break
			}
		}
		if !closed {
			t.Fatal("HTTP/2 空闲连接未关闭")
		}
	})
}
