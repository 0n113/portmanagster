package syslog

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"io"
	"math/big"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"
)

const (
	testName = "syslog.test"
	testApp  = "test-app"
)

func testMessage(sev int) Message {
	return Message{Severity: sev, Time: time.Unix(1_800_000_000, 0), MsgID: "raised", Body: []byte(`{"a":1}`)}
}

// checkMessage checks an RFC 5424 message and returns its body.
func checkMessage(t *testing.T, msg string, pri int) string {
	t.Helper()
	prefix := "<" + strconv.Itoa(pri) + ">1 2027-01-15T08:00:00Z "
	if !strings.HasPrefix(msg, prefix) {
		t.Fatalf("message %q, want prefix %q", msg, prefix)
	}
	fields := strings.SplitN(msg, " ", 8)
	if len(fields) != 8 || fields[3] != testApp || fields[5] != "raised" || fields[6] != "-" {
		t.Fatalf("header of %q", msg)
	}
	return fields[7]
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

func TestUDP(t *testing.T) {
	t.Parallel()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = pc.Close() }()
	w, err := New("udp://"+pc.LocalAddr().String()+"?facility=local3", testApp, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	m := testMessage(SeverityWarning)
	m.Hostname = "pc 1\n"
	err = w.Send(context.Background(), m)
	if err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 64<<10)
	_ = pc.SetReadDeadline(time.Now().Add(5 * time.Second))
	n, _, err := pc.ReadFrom(buf)
	if err != nil {
		t.Fatal(err)
	}
	// local3 (19) * 8 + warning (4); spaces are removed from header fields.
	msg := string(buf[:n])
	if body := checkMessage(t, msg, 19*8+4); body != `{"a":1}` || strings.Fields(msg)[2] != "pc1" {
		t.Fatalf("message %q", msg)
	}
}

func TestTCPReconnect(t *testing.T) {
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
			got <- readOctetCounted(bufio.NewReader(conn))
			// Close after one message: the sender must reconnect.
			_ = conn.Close()
		}
	}()
	w, err := New("tcp://"+ln.Addr().String(), testApp, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	for i := range 2 {
		err = w.Send(context.Background(), testMessage(SeverityCritical))
		if err != nil {
			t.Fatalf("send %d: %v", i, err)
		}
		checkMessage(t, <-got, 3*8+2)
		// Let the server close the connection before the next write.
		time.Sleep(50 * time.Millisecond)
	}
}

func TestTLS(t *testing.T) {
	t.Parallel()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: testName},
		DNSNames: []string{testName}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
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
	w, err := New("tls://127.0.0.1:"+port, testApp, &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12})
	if err != nil {
		t.Fatal(err)
	}
	if w.Send(context.Background(), testMessage(SeverityInfo)) == nil {
		t.Fatal("certificate without the address accepted")
	}
	w, err = New("tls://127.0.0.1:"+port, testApp, &tls.Config{RootCAs: pool, ServerName: testName, MinVersion: tls.VersionTLS12})
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	err = w.Send(context.Background(), testMessage(SeverityInfo))
	if err != nil {
		t.Fatal(err)
	}
	checkMessage(t, <-got, 3*8+6)
}

func TestURL(t *testing.T) {
	t.Parallel()
	for _, u := range []string{"udp://siem.lan", "tcp://siem.lan:1601", "tls://[2001:db8::1]", "udp://siem.lan/?facility=local7"} {
		_, err := New(u, testApp, nil)
		if err != nil {
			t.Errorf("%s: %v", u, err)
		}
	}
	for _, u := range []string{"siem.lan:514", "http://siem.lan", "udp://", "udp://siem.lan/path", "udp://siem.lan?facility=mail", "udp://user@siem.lan"} {
		_, err := New(u, testApp, nil)
		if err == nil {
			t.Errorf("%s accepted", u)
		}
	}
	w, _ := New("tls://siem.lan", testApp, nil)
	if w.Addr() != "siem.lan:6514" || w.ServerName() != "siem.lan" {
		t.Fatalf("addr %s, name %s", w.Addr(), w.ServerName())
	}
	w, _ = New("tcp://siem.lan", testApp, nil)
	if w.Addr() != "siem.lan:601" || w.ServerName() != "" {
		t.Fatalf("addr %s, name %s", w.Addr(), w.ServerName())
	}
}

func TestHeaderField(t *testing.T) {
	t.Parallel()
	for in, want := range map[string]string{"": "-", "   ": "-", "pc-1": "pc-1", "a b\tc": "abc", "äb": "b", "abcdef": "abcd"} {
		if got := headerField(in, 4); got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
}
