package main

type Config struct {
	Settings  Settings
	Prefixes  []Prefix
	Inbounds  []Inbound
	Outbounds []Outbound
	Sets      []IPSet
	Rules     []Rule
}
type Settings struct {
	UDPListeners                                                      string `json:",omitempty"`
	Username, PasswordHash, Endpoint, PrivateKey, DNS, OutDNS, Listen string
	Port, MTU, Keepalive, OutMTU, OutKeepalive                        int
	Isolate                                                           bool
}
type Prefix struct{ ID, Remark, CIDR string }
type Inbound struct {
	ID, Remark, PrivateKey, IPv4, IPv6, DNS, AllowedIPs, Expires string
	MTU, Keepalive                                               int
	QuotaGB                                                      float64
	Enabled                                                      bool
}
type Outbound struct {
	ExitSlot                     string `json:",omitempty"`
	ID, Remark, Config, ExitNode string
	Enabled                      bool
}
type IPSet struct{ ID, Remark, Categories, CIDRs string }
type Rule struct {
	ID, Remark, Destinations, Action string
	Enabled                          bool
	Inbounds, Sets                   []string
}
type Stats struct {
	RX, TX, LastSeen                  int64
	Status, Endpoint, DNS, AllowedIPs string
	Latency, Uptime                   float64
}
type State struct {
	Config                           Config
	Stats                            map[string]Stats
	Error, GeoUpdated, BGP, Firewall string
	Categories, ExitNodes            []string
	ExitStatus                       map[string]string
	ExitSlots                        []string
	Revision                         int64
}
