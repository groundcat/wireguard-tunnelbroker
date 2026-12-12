package main

import (
	"reflect"
	"strings"
	"testing"
)

const tailFixture = `{"BackendState":"Running","TUN":true,"ExitNodeStatus":{"ID":"node1","Online":true},"Peer":{
 "a":{"DNSName":"north.example.ts.net.","ID":"node1","HostName":"ubuntu","TailscaleIPs":["100.100.1.1"],"ExitNodeOption":true,"Online":true},
 "b":{"DNSName":"south.example.ts.net.","ID":"node2","HostName":"ubuntu","TailscaleIPs":["100.100.1.2"],"ExitNodeOption":true},
 "c":{"DNSName":"workstation.example.ts.net.","Online":true}}}`

func TestTailDiscovery(t *testing.T) {
	if exitTarget([]byte(tailFixture), "north") != "100.100.1.1" || exitTarget([]byte(tailFixture), "south") != "" || exitTarget([]byte(tailFixture), "workstation") != "" {
		t.Fatal("target must be an online exit")
	}
	if got := advertisedExits([]byte(tailFixture)); !reflect.DeepEqual(got, map[string]string{"north": "Needs setup", "south": "Offline"}) {
		t.Fatal(got)
	}
	for _, target := range []string{"north", "north.example.ts.net", "100.100.1.1"} {
		if err := selectedExit([]byte(tailFixture), target); err != nil {
			t.Error(target, err)
		}
	}
	for _, target := range []string{"south", "100.100.1.2", "", "ubuntu"} {
		if selectedExit([]byte(tailFixture), target) == nil {
			t.Error("accepted wrong exit", target)
		}
	}
	for _, bad := range []string{`{"BackendState":"NeedsLogin"}`, strings.Replace(tailFixture, `"Online":true`, `"Online":false`, 1), strings.Replace(tailFixture, `"TUN":true`, `"TUN":false`, 1)} {
		if selectedExit([]byte(bad), "north") == nil {
			t.Error("unavailable exit accepted")
		}
	}
}

func TestExitSlotExclusive(t *testing.T) {
	c := Config{Outbounds: []Outbound{{Enabled: true, ExitSlot: "west", ExitNode: "north"}, {Enabled: true, ExitNode: "west"}}}
	if e := prepare(&c, Config{}); e == nil || !strings.Contains(e.Error(), "one enabled exit") {
		t.Fatal(e)
	}
	c.Outbounds[1].Enabled = false
	if e := prepare(&c, Config{}); e != nil {
		t.Fatal(e)
	}
}
