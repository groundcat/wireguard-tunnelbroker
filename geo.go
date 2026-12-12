package main

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

const geoURL = "https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/geoip.dat"
const geoMaxSize = 128 << 20

// updateGeo validates the download before atomically replacing the last good file.
func updateGeo(dir string) (map[string][]string, error) {
	return updateGeoFromURLs(dir, geoURL, geoURL+".sha256sum")
}

func updateGeoFromURLs(dir, dataURL, checksumURL string) (map[string][]string, error) {
	client := &http.Client{Timeout: 2 * time.Minute}
	checksum, err := fetchGeo(client, checksumURL, 4096)
	if err != nil {
		return nil, err
	}
	fields := strings.Fields(string(checksum))
	if len(fields) == 0 {
		return nil, errors.New("geoip: missing SHA256 checksum")
	}
	want, err := hex.DecodeString(fields[0])
	if err != nil || len(want) != sha256.Size {
		return nil, errors.New("geoip: invalid SHA256 checksum")
	}
	data, err := fetchGeo(client, dataURL, geoMaxSize)
	if err != nil {
		return nil, err
	}
	got := sha256.Sum256(data)
	if hex.EncodeToString(got[:]) != hex.EncodeToString(want) {
		return nil, errors.New("geoip: SHA256 mismatch")
	}
	geo, err := decodeGeo(data)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(dir, 0755); err != nil {
		return nil, err
	}
	f, err := os.CreateTemp(dir, ".geoip-*")
	if err != nil {
		return nil, err
	}
	defer os.Remove(f.Name())
	defer f.Close()
	if err = f.Chmod(0644); err != nil {
		return nil, err
	}
	if _, err = f.Write(data); err != nil {
		return nil, err
	}
	if err = f.Sync(); err != nil {
		return nil, err
	}
	if err = f.Close(); err != nil {
		return nil, err
	}
	if err = os.Rename(f.Name(), filepath.Join(dir, "geoip.dat")); err != nil {
		return nil, err
	}
	return geo, nil
}

// loadGeo uses only the previously validated local dataset; it never uses HTTP.
func loadGeo(dir string) (map[string][]string, error) {
	f, err := os.Open(filepath.Join(dir, "geoip.dat"))
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, geoMaxSize+1))
	if err != nil {
		return nil, err
	}
	if len(data) > geoMaxSize {
		return nil, errors.New("geoip: file too large")
	}
	return decodeGeo(data)
}

func fetchGeo(client *http.Client, url string, limit int64) ([]byte, error) {
	resp, err := client.Get(url)
	if err != nil {
		return nil, fmt.Errorf("geoip download: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("geoip download: HTTP %d", resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, errors.New("geoip: download too large")
	}
	return data, nil
}

// The upstream protobuf schema is GeoIPList{entry=1}, GeoIP{country_code=1,
// cidr=2, reverse_match=3}, CIDR{ip=1,prefix=2}. Unknown fields are skipped.
func decodeGeo(data []byte) (map[string][]string, error) {
	out := make(map[string][]string)
	for len(data) > 0 {
		field, wire, value, _, err := geoField(&data)
		if err != nil {
			return nil, err
		}
		if field != 1 {
			continue
		}
		if wire != 2 {
			return nil, errors.New("geoip: invalid entry wire type")
		}
		country, cidrs, err := decodeGeoEntry(value)
		if err != nil {
			return nil, err
		}
		out[country] = append(out[country], cidrs...)
	}
	if len(out) == 0 {
		return nil, errors.New("geoip: empty dataset")
	}
	for country, cidrs := range out {
		sort.Strings(cidrs)
		n := 0
		for _, cidr := range cidrs {
			if n == 0 || cidrs[n-1] != cidr {
				cidrs[n] = cidr
				n++
			}
		}
		out[country] = cidrs[:n]
	}
	return out, nil
}

func decodeGeoEntry(data []byte) (string, []string, error) {
	var country string
	var cidrs []string
	var reverse bool
	for len(data) > 0 {
		field, wire, value, number, err := geoField(&data)
		if err != nil {
			return "", nil, err
		}
		switch field {
		case 1, 2:
			if wire != 2 {
				return "", nil, errors.New("geoip: invalid country or CIDR wire type")
			}
			if field == 1 {
				country = strings.ToUpper(strings.TrimSpace(string(value)))
			} else {
				cidr, err := decodeGeoCIDR(value)
				if err != nil {
					return "", nil, err
				}
				cidrs = append(cidrs, cidr)
			}
		case 3:
			if wire != 0 {
				return "", nil, errors.New("geoip: invalid reverse_match wire type")
			}
			reverse = number != 0
		}
	}
	if country == "" || reverse {
		return "", nil, errors.New("geoip: missing country or unsupported reverse_match")
	}
	return country, cidrs, nil
}

func decodeGeoCIDR(data []byte) (string, error) {
	var ip []byte
	var prefix uint64
	for len(data) > 0 {
		field, wire, value, number, err := geoField(&data)
		if err != nil {
			return "", err
		}
		switch field {
		case 1:
			if wire != 2 {
				return "", errors.New("geoip: invalid IP wire type")
			}
			ip = value
		case 2:
			if wire != 0 {
				return "", errors.New("geoip: invalid prefix wire type")
			}
			prefix = number
		}
	}
	addr, ok := netip.AddrFromSlice(ip)
	if !ok || prefix > uint64(addr.BitLen()) {
		return "", errors.New("geoip: invalid IP address or prefix length")
	}
	return netip.PrefixFrom(addr, int(prefix)).Masked().String(), nil
}

func geoVarint(data *[]byte) (uint64, error) {
	var n uint64
	for i := 0; i < 10; i++ {
		if len(*data) == 0 {
			return 0, errors.New("geoip: truncated protobuf varint")
		}
		b := (*data)[0]
		*data = (*data)[1:]
		if i == 9 && b > 1 {
			return 0, errors.New("geoip: protobuf varint overflow")
		}
		n |= uint64(b&127) << (7 * i)
		if b < 128 {
			return n, nil
		}
	}
	return 0, errors.New("geoip: invalid protobuf varint")
}

func geoField(data *[]byte) (field, wire uint64, value []byte, number uint64, err error) {
	tag, err := geoVarint(data)
	if err != nil {
		return 0, 0, nil, 0, err
	}
	field, wire = tag>>3, tag&7
	if field == 0 || field > (1<<29)-1 {
		return 0, 0, nil, 0, errors.New("geoip: invalid protobuf field number")
	}
	var size uint64
	switch wire {
	case 0:
		number, err = geoVarint(data)
		return
	case 1:
		size = 8
	case 2:
		size, err = geoVarint(data)
		if err != nil {
			return
		}
	case 5:
		size = 4
	default:
		err = errors.New("geoip: unsupported protobuf wire type")
		return
	}
	if size > uint64(len(*data)) {
		err = errors.New("geoip: truncated protobuf field")
		return
	}
	value, *data = (*data)[:int(size)], (*data)[int(size):]
	return
}
