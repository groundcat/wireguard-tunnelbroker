package main

import (
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestQuotaReset(t *testing.T) {
	var m meter
	i := Inbound{Enabled: true, QuotaGB: 1}
	now := time.Date(2026, 12, 31, 23, 59, 59, 0, time.UTC)
	m.record("2026-12", 600000000, 300000000)
	m.record("2026-12", 50000000, 50000000) // peer recreated
	if suspendedReason(i, m, now) != "Quota reached" {
		t.Fatal(m)
	}
	m.record("2027-01", 50000001, 50000003)
	if m.RX != 1 || m.TX != 3 || suspendedReason(i, m, now) != "" {
		t.Fatal(m)
	}
	i.Expires = "2027-01-01"
	if suspendedReason(i, m, now.Add(time.Second)) != "Expired" {
		t.Fatal("expiry boundary")
	}
}

func TestAuthBoundary(t *testing.T) {
	b := broker{session: "ok", until: time.Now().Add(time.Hour)}
	b.state.Config = Config{Settings: Settings{PasswordHash: "secret-hash", PrivateKey: "secret-server"}, Inbounds: []Inbound{{PrivateKey: "secret-peer"}}}
	for _, tc := range []struct {
		path   string
		auth   bool
		want   int
		secret bool
	}{{"export", false, 401, false}, {"state", true, 200, false}, {"export", true, 200, true}, {"qr", false, 401, false}} {
		r := httptest.NewRequest("GET", "https://example.com/api/"+tc.path, nil)
		if tc.auth {
			r.Header.Set("Cookie", "__Host-wgtb=ok")
		}
		w := httptest.NewRecorder()
		b.api(w, r)
		if w.Code != tc.want || strings.Contains(w.Body.String(), "secret-") != tc.secret {
			t.Fatal(tc, w.Code)
		}
	}
	r := httptest.NewRequest("POST", "https://example.com/api/logout", strings.NewReader("{}"))
	r.Header.Set("Cookie", "__Host-wgtb=ok")
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Origin", "https://other.example")
	w := httptest.NewRecorder()
	b.api(w, r)
	if w.Code != 403 || b.session != "ok" {
		t.Fatal("cross-origin mutation")
	}
}
