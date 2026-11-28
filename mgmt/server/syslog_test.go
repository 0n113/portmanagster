package server

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"io"
	"math/big"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"
)

const syslogName = "syslog.test"

func testEvent(level, event string) AlertEvent {
	now := time.Unix(1_800_000_000, 0).UTC()
	return AlertEvent{Event: event, Alert: Alert{
		ID: 7, Computer: "c1", Hostname: hostPC1, Group: groupOffice, Kind: AlertDenials, Subject: appCurl,
		Level: level, Message: "Curl: 600 connections blocked", First: now, Last: now, Count: 600, State: StateNew,
	}}
}

// checkSyslogMessage checks an RFC 5424 message and returns its JSON.
func checkSyslogMessage(t *testing.T, msg string, pri int, event string) *WebhookPayload {
	t.Helper()
	prefix := "<" + strconv.Itoa(pri) + ">1 "
	if !strings.HasPrefix(msg, prefix) {
		t.Fatalf("message %q, want prefix %q", msg, prefix)
	}
	fields := strings.SplitN(msg, " ", 8)
	if len(fields) != 8 || fields[3] != syslogApp || fields[5] != event || fields[6] != "-" {
		t.Fatalf("header of %q", msg)
	}
	_, err := time.Parse(time.RFC3339, fields[1])
	if err != nil {
		t.Fatalf("timestamp %q: %v", fields[1], err)
	}
	var p WebhookPayload
	err = json.Unmarshal([]byte(fields[7]), &p)
	if err != nil {
		t.Fatalf("body of %q: %v", msg, err)
	}
	return &p
}

func TestSyslogUDP(t *testing.T) {
	t.Parallel()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = pc.Close() }()
	l, err := NewSyslog("udp://"+pc.LocalAddr().String()+"?facility=local3", LevelWarning, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	ctx := context.Background()

	// local3 (19) * 8 + warning (4).
	err = l.Send(ctx, testEvent(LevelWarning, EventRaised))
	if err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 64<<10)
	_ = pc.SetReadDeadline(time.Now().Add(5 * time.Second))
	n, _, err := pc.ReadFrom(buf)
	if err != nil {
		t.Fatal(err)
	}
	p := checkSyslogMessage(t, string(buf[:n]), 19*8+4, EventRaised)
	if p.Alert.Kind != AlertDenials || p.Alert.Count != 600 || !strings.Contains(p.Text, "[warning] pc-1 (office)") {
		t.Fatalf("payload: %+v", p)
	}

	// Resolved events are notices.
	err = l.Send(ctx, testEvent(LevelCritical, EventResolved))
	if err != nil {
		t.Fatal(err)
	}
	n, _, err = pc.ReadFrom(buf)
	if err != nil {
		t.Fatal(err)
	}
	checkSyslogMessage(t, string(buf[:n]), 19*8+5, EventResolved)

	// Notify drops levels below the minimum.
	l.Notify([]AlertEvent{testEvent(LevelInfo, EventRaised), testEvent(LevelCritical, EventRaised)})
	if len(l.queue) != 1 {
		t.Fatalf("queued %d", len(l.queue))
	}
}

// readOctetCounted reads one octet-counted message; it returns "" on an
// error, as it runs in the goroutine of a test server.
func readOctetCounted(r *bufio.Reader) string {
	size, err := r.ReadString(' ')
	if err != nil {
		return ""
	}
	n, err := strconv.Atoi(strings.TrimSpace(size))
	if err != nil {
		return ""
	}
	buf := make([]byte, n)
	_, err = io.ReadFull(r, buf)
	if err != nil {
		return ""
	}
	return string(buf)
}

func TestSyslogTCPReconnect(t *testing.T) {
	t.Parallel()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	got := make(chan string, 4)
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			r := bufio.NewReader(conn)
			got <- readOctetCounted(r)
			// Close after one message: the sender must reconnect.
			_ = conn.Close()
		}
	}()
	l, err := NewSyslog("tcp://"+ln.Addr().String(), "", nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	for i := range 2 {
		err = l.Send(context.Background(), testEvent(LevelCritical, EventRaised))
		if err != nil {
			t.Fatalf("send %d: %v", i, err)
		}
		// Let the server close the connection before the next write.
		msg := <-got
		checkSyslogMessage(t, msg, 3*8+2, EventRaised)
		time.Sleep(50 * time.Millisecond)
	}
}

func TestSyslogTLS(t *testing.T) {
	t.Parallel()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: syslogName},
		DNSNames: []string{syslogName}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, _ := x509.ParseCertificate(der)
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}, MinVersion: tls.VersionTLS12,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	got := make(chan string, 1)
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			// A failed handshake gives "".
			if msg := readOctetCounted(bufio.NewReader(conn)); msg != "" {
				got <- msg
			}
			_ = conn.Close()
		}
	}()
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	_, port, _ := net.SplitHostPort(ln.Addr().String())

	// The name in the URL is checked: an IP is not in the certificate.
	l, err := NewSyslog("tls://127.0.0.1:"+port, "", &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if l.Send(context.Background(), testEvent(LevelInfo, EventRaised)) == nil {
		t.Fatal("certificate without the address accepted")
	}
	l, err = NewSyslog("tls://127.0.0.1:"+port, "", &tls.Config{RootCAs: pool, ServerName: syslogName, MinVersion: tls.VersionTLS12}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	err = l.Send(context.Background(), testEvent(LevelInfo, EventRaised))
	if err != nil {
		t.Fatal(err)
	}
	checkSyslogMessage(t, <-got, 3*8+6, EventRaised)
}

func TestSyslogURL(t *testing.T) {
	t.Parallel()
	for _, u := range []string{"udp://siem.lan", "tcp://siem.lan:1601", "tls://[2001:db8::1]", "udp://siem.lan/?facility=local7"} {
		_, err := NewSyslog(u, "", nil, nil)
		if err != nil {
			t.Errorf("%s: %v", u, err)
		}
	}
	for _, u := range []string{"siem.lan:514", "http://siem.lan", "udp://", "udp://siem.lan/path", "udp://siem.lan?facility=mail"} {
		_, err := NewSyslog(u, "", nil, nil)
		if err == nil {
			t.Errorf("%s accepted", u)
		}
	}
	l, _ := NewSyslog("tls://siem.lan", "", nil, nil)
	if l.Addr() != "siem.lan:6514" || l.tls.ServerName != "siem.lan" {
		t.Fatalf("addr %s, name %s", l.Addr(), l.tls.ServerName)
	}
	_, err := NewSyslog("udp://siem.lan", "loud", nil, nil)
	if err == nil {
		t.Fatal("bad level accepted")
	}
}
