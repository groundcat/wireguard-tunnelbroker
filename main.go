package main

import (
	"bytes"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"
)

//go:embed web/*
var assets embed.FS

type broker struct {
	sync.Mutex
	panelAddr string // actual bound socket; a pending Listen change needs a restart
	state     State
	geo       map[string][]string
	usage     map[string]meter
	session   string
	until     time.Time
	updating  sync.Mutex
	login     sync.Mutex
}

func secret() string { var b [32]byte; rand.Read(b[:]); return hex.EncodeToString(b[:]) }
func digest(pass, salt string) string {
	key, err := pbkdf2.Key(sha256.New, pass, []byte(salt), 600000, 32)
	if err != nil {
		panic(err)
	}
	return salt + ":" + hex.EncodeToString(key)
}
func writeJSON(path string, v any) error {
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".save-")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err = f.Write(data); err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	return os.Rename(f.Name(), path)
}

func initialize() error {
	if _, err := os.Stat("config.json"); !os.IsNotExist(err) {
		return errors.New("config.json already exists or inaccessible")
	}
	if len(os.Args) < 4 {
		return errors.New("usage: wgtb init endpoint listen-address:port [prefix ...] (password on stdin)")
	}
	p, err := io.ReadAll(io.LimitReader(os.Stdin, 1025))
	if err != nil {
		return err
	}
	pass := strings.TrimSpace(string(p))
	if len(pass) < 16 || len(pass) > 1024 {
		return errors.New("use a 16–1024 byte password")
	}
	c := Config{Settings: Settings{Username: "admin", PasswordHash: digest(pass, secret()), PrivateKey: newKey(), Endpoint: os.Args[2], Listen: os.Args[3], DNS: "1.1.1.1, 2606:4700:4700::1111", OutDNS: "1.1.1.1", Port: 51820, MTU: 1420, OutMTU: 1420, Keepalive: 25, OutKeepalive: 25, Isolate: true}}
	c.Settings.MTU = underlayMTU()
	c.Settings.OutMTU = c.Settings.MTU
	for _, cidr := range os.Args[4:] {
		c.Prefixes = append(c.Prefixes, Prefix{CIDR: cidr})
	}
	if err := prepare(&c, Config{}); err != nil {
		return err
	}
	return writeJSON("config.json", c)
}

func (b *broker) refreshGeo() error {
	if !b.updating.TryLock() {
		return errors.New("update already running")
	}
	defer b.updating.Unlock()
	dir, e := os.MkdirTemp(".", ".update-")
	if e != nil {
		return e
	}
	defer os.RemoveAll(dir)
	g, err := updateGeo(dir)
	if err != nil {
		return err
	}
	b.Lock()
	defer b.Unlock()
	if _, err := kernelBuild(b.state.Config, g, nil); err != nil {
		return err
	}
	old := b.geo
	b.geo = g
	if err = b.sync(); err == nil {
		err = os.Rename(filepath.Join(dir, "geoip.dat"), "geoip.dat")
	}
	if err != nil {
		b.geo = old
		b.sync()
		return err
	}
	b.setGeo(g)
	return nil
}
func (b *broker) setGeo(g map[string][]string) {
	b.geo = g
	b.state.Categories = nil
	for k := range g {
		b.state.Categories = append(b.state.Categories, k)
	}
	slices.Sort(b.state.Categories)
	if f, e := os.Stat("geoip.dat"); e == nil {
		b.state.GeoUpdated = f.ModTime().UTC().Format(time.RFC3339)
	}
}

func main() {
	if len(os.Args) > 1 && os.Args[1] == "init" {
		if err := initialize(); err != nil {
			log.Fatal(err)
		}
		return
	}
	b := &broker{usage: map[string]meter{}, state: State{Revision: time.Now().UnixMilli(), Stats: map[string]Stats{}}}
	raw, err := os.ReadFile("config.json")
	if err != nil {
		log.Fatal(err)
	}
	if err = json.Unmarshal(raw, &b.state.Config); err != nil {
		log.Fatal(err)
	}
	if data, e := os.ReadFile("usage.json"); e == nil {
		if e = json.Unmarshal(data, &b.usage); e != nil {
			log.Fatal(e)
		}
	} else if !os.IsNotExist(e) {
		log.Fatal(e)
	}
	if g, e := loadGeo("."); e == nil {
		b.setGeo(g)
	} else {
		log.Print(e)
	}
	listener, err := net.Listen("tcp", b.state.Config.Settings.Listen)
	if err != nil {
		log.Fatal(err)
	}
	b.panelAddr = listener.Addr().String()
	b.sample()
	b.sync()
	b.diagnostics()
	go func() {
		for {
			if f, e := os.Stat("geoip.dat"); e != nil || time.Since(f.ModTime()) >= 24*time.Hour || b.missingGeo() {
				if e = b.refreshGeo(); e != nil {
					log.Print("GeoIP: ", e)
				}
			}
			time.Sleep(time.Hour)
		}
	}()
	go func() {
		for tick := 0; ; tick++ {
			time.Sleep(5 * time.Second)
			b.Lock()
			changed := b.sample()
			if changed || tick%6 == 0 {
				b.sync()
			}
			if tick%3 == 0 {
				b.diagnostics()
			}
			b.Unlock()
			if tick%12 == 0 {
				b.probeAll()
			}
		}
	}()
	files, _ := fs.Sub(assets, "web")
	mux := http.NewServeMux()
	mux.Handle("/", http.FileServerFS(files))
	mux.HandleFunc("/api/", b.api)
	srv := http.Server{Addr: b.state.Config.Settings.Listen, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 20 * time.Second, WriteTimeout: 2 * time.Minute, IdleTimeout: time.Minute, TLSConfig: &tls.Config{MinVersion: tls.VersionTLS13}, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Security-Policy", "default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' blob: data:; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Cache-Control", "no-store")
		mux.ServeHTTP(w, r)
	})}
	log.Fatal(srv.ServeTLS(listener, "panel.crt", "panel.key"))
}
func (b *broker) missingGeo() bool { b.Lock(); defer b.Unlock(); return len(b.geo) == 0 }

func reply(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(v)
}
func (b *broker) api(w http.ResponseWriter, r *http.Request) {
	path := strings.TrimPrefix(r.URL.Path, "/api/")
	get := slices.Contains([]string{"state", "export", "client", "qr"}, path)
	if (get && r.Method != "GET") || (!get && (r.Method != "POST" || strings.Split(r.Header.Get("Content-Type"), ";")[0] != "application/json")) {
		http.Error(w, "Expected JSON POST or read-only GET", 405)
		return
	}
	if o := r.Header.Get("Origin"); o != "" && o != "https://"+r.Host {
		http.Error(w, "Origin mismatch", 403)
		return
	}
	var data []byte
	var err error
	if !get {
		limit := int64(8 << 20)
		if path == "login" {
			limit = 8192
		} else if _, e := r.Cookie("__Host-wgtb"); e != nil {
			http.Error(w, "Sign in required", 401)
			return
		}
		data, err = io.ReadAll(http.MaxBytesReader(w, r.Body, limit))
		if err != nil || !json.Valid(data) {
			http.Error(w, "Invalid JSON or over 8 MiB", 400)
			return
		}
	}
	b.Lock()
	locked := true
	defer func() {
		if locked {
			b.Unlock()
		}
	}()
	c := b.state.Config
	s := c.Settings
	if path == "login" {
		if !b.login.TryLock() {
			http.Error(w, "Another login in progress", 429)
			return
		}
		defer b.login.Unlock()
		var req struct{ Username, Password string }
		json.Unmarshal(data, &req)
		salt, _, _ := strings.Cut(s.PasswordHash, ":")
		b.Unlock()
		valid := len(req.Password) <= 1024 && subtle.ConstantTimeCompare([]byte(digest(req.Password, salt)), []byte(s.PasswordHash)) == 1 && req.Username == s.Username
		b.Lock()
		if !valid || b.state.Config.Settings != s {
			ip, _, _ := net.SplitHostPort(r.RemoteAddr)
			log.Printf("WGTB login failed from %s", ip)
			http.Error(w, "Invalid credentials", 401)
			return
		}
		b.session = secret()
		b.until = time.Now().Add(12 * time.Hour)
		http.SetCookie(w, &http.Cookie{Name: "__Host-wgtb", Value: b.session, Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode, Expires: b.until})
		reply(w, struct{}{})
		return
	}
	ck, e := r.Cookie("__Host-wgtb")
	if e != nil || b.session == "" || time.Now().After(b.until) || subtle.ConstantTimeCompare([]byte(ck.Value), []byte(b.session)) != 1 {
		http.Error(w, "Sign in required", 401)
		return
	}
	switch path {
	case "logout":
		b.session = ""
	case "state":
		st := b.state
		st.Config.Settings.PrivateKey = ""
		st.Config.Settings.PasswordHash = ""
		st.Config.Inbounds = slices.Clone(c.Inbounds)
		for i := range st.Config.Inbounds {
			st.Config.Inbounds[i].PrivateKey = ""
		}
		reply(w, st)
		return
	case "export":
		w.Header().Set("Content-Disposition", `attachment; filename="wgtb.json"`)
		reply(w, c)
		return
	case "client", "qr":
		for _, i := range c.Inbounds {
			if i.ID == r.URL.Query().Get("id") {
				profile := client(c, i)
				if path == "client" {
					w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="wg%s.conf"`, i.ID))
					w.Header().Set("Content-Type", "text/plain")
					io.WriteString(w, profile)
					return
				}
				png, e := command(profile, "qrencode", "-o", "-", "-s", "6")
				if e != nil {
					http.Error(w, "QR encoding failed", 422)
					return
				}
				w.Header().Set("Content-Type", "image/png")
				w.Write(png)
				return
			}
		}
		http.NotFound(w, r)
		return
	case "validate":
		var req struct{ Config string }
		json.Unmarshal(data, &req)
		b.Unlock()
		locked = false
		t, e := parseWG(req.Config, s)
		if e == nil {
			reply(w, Stats{Endpoint: t.Endpoint, DNS: t.DNS, AllowedIPs: t.AllowedIPs})
			return
		}
		err = e
	case "check":
		var req struct{ ID string }
		json.Unmarshal(data, &req)
		b.Unlock()
		locked = false
		st, e := b.probe(req.ID)
		if e == nil {
			reply(w, st)
			return
		}
		err = e
	case "sync":
		b.sample()
		err = b.sync()
		b.diagnostics()
	case "update":
		b.Unlock()
		locked = false
		err = b.refreshGeo()
	case "save", "import":
		err = b.save(data, path == "import")
	default:
		http.NotFound(w, r)
		return
	}
	if err != nil {
		http.Error(w, err.Error(), 422)
		return
	}
	reply(w, struct{}{})
}

func (b *broker) save(data []byte, restore bool) error {
	var req struct {
		Config   Config
		Revision int64
		Password string
	}
	var dst any = &req
	if restore {
		dst = &req.Config
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	old := b.state.Config
	c := req.Config
	if !restore {
		if req.Revision != b.state.Revision {
			return errors.New("Configuration changed; reload before saving")
		}
		c.Settings.PasswordHash = old.Settings.PasswordHash
		c.Settings.PrivateKey = old.Settings.PrivateKey
		if req.Password != "" {
			if len(req.Password) < 16 || len(req.Password) > 1024 {
				return errors.New("Password must be 16–1024 bytes")
			}
			c.Settings.PasswordHash = digest(req.Password, secret())
		}
	}
	salt, hash, ok := strings.Cut(c.Settings.PasswordHash, ":")
	_, e := hex.DecodeString(salt + hash)
	if !ok || e != nil || len(hash) != 64 || len(salt) != 64 {
		return errors.New("Invalid password hash")
	}
	if c.Settings.MTU == 0 {
		c.Settings.MTU = underlayMTU()
	}
	if c.Settings.OutMTU == 0 {
		c.Settings.OutMTU = underlayMTU()
	}
	if err := prepare(&c, old); err != nil {
		return err
	}
	if strings.TrimSpace(c.Settings.Username) == "" || c.Settings.Listen == "" || c.Settings.Endpoint == "" || !port(c.Settings.Port) {
		return errors.New("Username, panel listener, endpoint and WireGuard port are required")
	}
	for _, mtu := range []int{c.Settings.MTU, c.Settings.OutMTU} {
		if mtu != 0 && (mtu < 1280 || mtu > 65535) {
			return errors.New("Choose a dual-stack MTU of 1280–65535, or 0 for automatic")
		}
	}
	if _, err := kernelBuild(c, b.geo, nil); err != nil {
		return err
	}
	b.sample()
	b.state.Config = c
	err := b.sync()
	if err == nil {
		err = writeJSON("config.json", c)
	}
	if err != nil {
		b.state.Config = old
		b.sync()
		return err
	}
	if old.Settings.PasswordHash != c.Settings.PasswordHash || old.Settings.Username != c.Settings.Username {
		b.session = ""
	}
	b.state.Revision++
	b.state.Stats = map[string]Stats{}
	b.sample()
	b.diagnostics()
	return nil
}
