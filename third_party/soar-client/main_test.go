package main

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"testing"
)

func TestDecodePublicKey(t *testing.T) {
	pub, _, err := ed25519.GenerateKey(bytes.NewReader(make([]byte, 64)))
	if err != nil {
		t.Fatal(err)
	}
	for name, encoded := range map[string]string{
		"base64":     base64.StdEncoding.EncodeToString(pub),
		"base64-raw": base64.RawStdEncoding.EncodeToString(pub),
		"hex":        hex.EncodeToString(pub),
	} {
		got, err := decodePublicKey(" " + encoded + " ")
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if !got.Equal(pub) {
			t.Fatalf("%s: key mismatch", name)
		}
	}
	for _, bad := range []string{"", "not-a-key", hex.EncodeToString(pub[:16])} {
		if _, err := decodePublicKey(bad); err == nil {
			t.Fatalf("accepted bad key %q", bad)
		}
	}
}

func TestParseResolvers(t *testing.T) {
	got, err := parseResolvers("8.8.8.8, 1.1.1.1:5353,[2001:4860:4860::8888],8.8.8.8:53")
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"8.8.8.8:53", "1.1.1.1:5353", "[2001:4860:4860::8888]:53"}
	if len(got) != len(want) {
		t.Fatalf("got %v want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("got %v want %v", got, want)
		}
	}
	if _, err := parseResolvers("8.8.8.8:notaport"); err == nil {
		t.Fatal("accepted bad port")
	}
	if got, err := parseResolvers(""); err != nil || len(got) != 0 {
		t.Fatalf("empty: %v %v", got, err)
	}
}

func TestParseUDPHeader(t *testing.T) {
	// atyp=domain "dns.example" port 53, then payload.
	packet := []byte{0x03, 11}
	packet = append(packet, []byte("dns.example")...)
	packet = append(packet, 0, 53, 0xAA, 0xBB)
	dst, headerLen, err := parseUDPHeader(packet)
	if err != nil {
		t.Fatal(err)
	}
	if dst != "dns.example:53" || headerLen != len(packet)-2 {
		t.Fatalf("dst=%q headerLen=%d", dst, headerLen)
	}
	if _, _, err := parseUDPHeader([]byte{0x09, 1, 2}); err == nil {
		t.Fatal("accepted bad address type")
	}
}

func TestListenLoopbackRefusesPublic(t *testing.T) {
	if _, err := listenLoopback("0.0.0.0:0"); err == nil {
		t.Fatal("accepted non-loopback bind")
	}
	ln, err := listenLoopback("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ln.Close()
}
