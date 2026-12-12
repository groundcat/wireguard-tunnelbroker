package main

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func geoTestBytes(field byte, data []byte) []byte {
	out := []byte{field<<3 | 2}
	n := len(data)
	for n >= 128 {
		out = append(out, byte(n)|128)
		n >>= 7
	}
	return append(append(out, byte(n)), data...)
}

func geoTestEntry(country string, ip []byte, prefix byte) []byte {
	cidr := append(geoTestBytes(1, ip), 16, prefix)
	entry := append(geoTestBytes(1, []byte(country)), geoTestBytes(2, cidr)...)
	return geoTestBytes(1, entry)
}

func TestDecodeGeo(t *testing.T) {
	data := geoTestEntry("us", []byte{192, 0, 2, 129}, 24)
	data = append(data, geoTestEntry("US", []byte{192, 0, 2, 1}, 24)...)
	data = append(data, geoTestEntry("private", []byte{0x20, 1, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1}, 32)...)
	// Unknown varint, fixed64, bytes and fixed32 fields.
	data = append(data, 32, 1, 41, 0, 0, 0, 0, 0, 0, 0, 0, 50, 1, 42, 61, 0, 0, 0, 0)
	got, err := decodeGeo(data)
	want := map[string][]string{"US": {"192.0.2.0/24"}, "PRIVATE": {"2001:db8::/32"}}
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("decodeGeo = %v, %v; want %v", got, err, want)
	}
	// A missing proto3 prefix is the valid default /0.
	zero := geoTestBytes(1, append(geoTestBytes(1, []byte("zz")), geoTestBytes(2, geoTestBytes(1, []byte{1, 2, 3, 4}))...))
	got, err = decodeGeo(zero)
	if err != nil || got["ZZ"][0] != "0.0.0.0/0" {
		t.Fatalf("default prefix: %v, %v", got, err)
	}
}

func TestDecodeGeoRejectsMalformed(t *testing.T) {
	cases := [][]byte{
		nil, {0}, {10, 255}, {10, 10, 1}, {8, 1}, {11},
		bytes.Repeat([]byte{255}, 11),
		geoTestEntry("", []byte{1, 2, 3, 4}, 24),
		geoTestEntry("US", []byte{1, 2, 3}, 24),
		geoTestEntry("US", []byte{1, 2, 3, 4}, 33),
		geoTestEntry("US", make([]byte, 16), 129),
		geoTestBytes(1, append(geoTestBytes(1, []byte("US")), 24, 1)),
		geoTestBytes(1, []byte{8, 1}),
	}
	for i, data := range cases {
		if _, err := decodeGeo(data); err == nil {
			t.Errorf("case %d accepted malformed data", i)
		}
	}
}

func TestUpdateGeoLastGoodAndOffline(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "nested")
	good := geoTestEntry("us", []byte{192, 0, 2, 129}, 24)
	data := good
	checksum := fmt.Sprintf("%x  geoip.dat\n", sha256.Sum256(data))
	status := http.StatusOK
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(status)
		if r.URL.Path == "/checksum" {
			fmt.Fprint(w, checksum)
		} else {
			w.Write(data)
		}
	}))
	defer server.Close()
	update := func() (map[string][]string, error) {
		return updateGeoFromURLs(dir, server.URL+"/data", server.URL+"/checksum")
	}
	want, err := update()
	if err != nil {
		t.Fatal(err)
	}
	for _, failure := range []string{"checksum", "malformed", "empty", "http"} {
		switch failure {
		case "checksum":
			checksum = fmt.Sprintf("%064x", 0)
		case "malformed":
			data = []byte{10, 255}
			checksum = fmt.Sprintf("%x", sha256.Sum256(data))
		case "empty":
			checksum = ""
		case "http":
			status = http.StatusBadGateway
		}
		if _, err := update(); err == nil {
			t.Fatalf("%s update succeeded", failure)
		}
		stored, err := os.ReadFile(filepath.Join(dir, "geoip.dat"))
		if err != nil || !bytes.Equal(stored, good) {
			t.Fatalf("%s replaced last good file: %v", failure, err)
		}
	}
	server.Close()
	got, err := loadGeo(dir)
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("offline load: %v, %v", got, err)
	}
	files, err := os.ReadDir(dir)
	if err != nil || len(files) != 1 || files[0].Name() != "geoip.dat" {
		t.Fatalf("unexpected files: %v, %v", files, err)
	}
	if _, err := loadGeo(t.TempDir()); err == nil {
		t.Fatal("missing local dataset accepted")
	}
}
