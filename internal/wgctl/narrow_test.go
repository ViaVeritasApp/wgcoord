package wgctl

import (
	"encoding/base64"
	"errors"
	"reflect"
	"strings"
	"testing"
)

// key returns a canonical WireGuard key made of one repeated byte.
func key(b byte) string {
	raw := make([]byte, 32)
	for i := range raw {
		raw[i] = b
	}
	return base64.StdEncoding.EncodeToString(raw)
}

// fakeLive makes `wg show <dev> allowed-ips` answer with live, and records
// every changing command.
func fakeLive(t *testing.T, live string) *[]string {
	t.Helper()
	var calls []string
	oldOut, oldRun := output, runWG
	output = func(name string, args ...string) (string, error) {
		if got := name + " " + strings.Join(args, " "); got != "wg show wg0 allowed-ips" {
			t.Fatalf("unexpected query %q", got)
		}
		return live, nil
	}
	runWG = func(name string, args ...string) error {
		calls = append(calls, name+" "+strings.Join(args, " "))
		return nil
	}
	t.Cleanup(func() { output, runWG = oldOut, oldRun })
	return &calls
}

func TestNarrowOnlyTakesAway(t *testing.T) {
	gone, moved, shrunk, grown, same := key(1), key(2), key(3), key(4), key(5)
	calls := fakeLive(t, strings.Join([]string{
		gone + "\t10.8.0.9/32",
		moved + "\t10.8.0.101/32",
		shrunk + "\t10.8.0.11/32 10.42.1.0/24",
		grown + "\t10.8.0.12/32",
		same + "\t(none)",
	}, "\n")+"\n")

	err := narrow("wg0", []Peer{
		{PublicKey: moved, AllowedIPs: []string{"10.8.0.150/32"}},
		{PublicKey: shrunk, AllowedIPs: []string{"10.8.0.11/32"}},
		{PublicKey: grown, AllowedIPs: []string{"10.8.0.12/32", "10.42.2.0/24"}},
		{PublicKey: same, AllowedIPs: []string{"10.8.0.13/32"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		"wg set wg0 peer " + gone + " remove",
		"wg set wg0 peer " + moved + " remove",
		// Narrowed in place: removing a node would drop its session.
		"wg set wg0 peer " + shrunk + " allowed-ips 10.8.0.11/32",
	}
	if !reflect.DeepEqual(*calls, want) {
		t.Fatalf("calls:\n%s\nwant:\n%s", strings.Join(*calls, "\n"), strings.Join(want, "\n"))
	}
}

// A client may be allowed several ranges in one comma-joined string.
func TestNarrowSplitsJoinedAllowedIPs(t *testing.T) {
	hub := key(1)
	calls := fakeLive(t, hub+"\t10.8.0.1/32 10.42.0.0/24\n")
	if err := narrow("wg0", []Peer{{PublicKey: hub, AllowedIPs: []string{"10.8.0.1/32, 10.42.0.0/24"}}}); err != nil {
		t.Fatal(err)
	}
	if len(*calls) != 0 {
		t.Fatalf("nothing changed, yet: %v", *calls)
	}
}

// One peer `wg` refuses must not keep the others alive.
func TestNarrowContinuesPastAFailure(t *testing.T) {
	calls := fakeLive(t, key(1)+"\t10.8.0.9/32\n"+key(2)+"\t10.8.0.10/32\n")
	record := runWG
	runWG = func(name string, args ...string) error {
		_ = record(name, args...)
		return errors.New("boom")
	}
	if err := narrow("wg0", nil); err == nil || !strings.Contains(err.Error(), "boom") {
		t.Fatalf("failure not reported: %v", err)
	}
	if len(*calls) != 2 {
		t.Fatalf("stopped at the first failure: %v", *calls)
	}
}

// `wg syncconf` refuses a whole config over one bad line. The peers that were
// meant to go must still go.
func TestFailedSyncStillTakesAccessAway(t *testing.T) {
	t.Setenv("WGCOORD_CONFIG", t.TempDir()+"/config.json")
	revoked, kept := key(1), key(2)
	calls := fakeLive(t, revoked+"\t10.8.0.9/32\n"+kept+"\t10.8.0.10/32\n")
	record := runWG
	runWG = func(name string, args ...string) error {
		if args[0] == "syncconf" {
			return errors.New("Configuration parsing error")
		}
		return record(name, args...)
	}
	err := wgSyncconf("wg0", Interface{Name: "wg0", Peers: []Peer{{PublicKey: kept, AllowedIPs: []string{"10.8.0.10/32"}}}})
	if err == nil || !strings.Contains(err.Error(), "Configuration parsing error") {
		t.Fatalf("sync error lost: %v", err)
	}
	if want := []string{"wg set wg0 peer " + revoked + " remove"}; !reflect.DeepEqual(*calls, want) {
		t.Fatalf("calls = %v; want %v", *calls, want)
	}
}

// wg-quick runs PostUp lines as root, so no field may start a new line.
func TestRenderQuickConfigAddressCannotInject(t *testing.T) {
	out := RenderQuickConfig(Interface{Address: "10.8.0.2/24\nPostUp = touch /tmp/pwned #/24", PrivateKey: key(1)})
	for _, line := range strings.Split(out, "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), "PostUp") {
			t.Fatalf("address injected a hook:\n%s", out)
		}
	}
}

// Two profiles may share an interface name, and even an address: only the key
// says whose tunnel is up.
func TestCarries(t *testing.T) {
	old := output
	t.Cleanup(func() { output = old })
	output = func(string, ...string) (string, error) { return key(1) + "\n", nil }
	if !carries("wg0", key(1)) {
		t.Error("own tunnel not recognised")
	}
	if carries("wg0", key(2)) {
		t.Error("another profile's tunnel accepted")
	}
	output = func(string, ...string) (string, error) { return "", errors.New("no such device") }
	if carries("wg0", "") {
		t.Error("accepted without a device")
	}
}
