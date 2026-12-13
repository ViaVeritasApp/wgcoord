package coordinator

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"wgcoord/internal/config"
	"wgcoord/internal/firewall"
	"wgcoord/internal/token"
	"wgcoord/internal/wgctl"
)

func testKey(b byte) string {
	raw := make([]byte, 32)
	for i := range raw {
		raw[i] = b
	}
	return base64.StdEncoding.EncodeToString(raw)
}

// savedFixture stores accessFixture with real keys and a token per client
// ("tok-" + id), and returns a server on it.
func savedFixture(t *testing.T) *httptest.Server {
	t.Helper()
	config.SetPath(filepath.Join(t.TempDir(), "config.json"))
	t.Cleanup(func() { config.SetPath("") })
	cc := accessFixture()
	cc.Interface, cc.ListenPort, cc.ControlPort = "wg0", 51820, 51821
	cc.PublicKey = testKey(100)
	for i, c := range cc.Clients {
		c.PublicKey, c.TokenHash = testKey(byte(i+1)), token.Hash("tok-"+c.ID)
	}
	if err := config.Save(&config.Config{Mode: config.ModeCoordinator, Coordinator: cc}); err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(NewServer(NewStore()).Handler())
	t.Cleanup(srv.Close)
	return srv
}

func postAs(t *testing.T, srv *httptest.Server, id, path string, body map[string]any) (int, string) {
	t.Helper()
	raw, _ := json.Marshal(body)
	req, _ := http.NewRequest(http.MethodPost, srv.URL+path, bytes.NewReader(raw))
	req.Header.Set("Authorization", "Bearer tok-"+id)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var out bytes.Buffer
	_, _ = out.ReadFrom(resp.Body)
	return resp.StatusCode, out.String()
}

// The firewall knows a hub-only client by its address, so only the operator
// may choose it.
func TestRegisterHubOnlyCannotPickItsAddress(t *testing.T) {
	srv := savedFixture(t)
	code, body := postAs(t, srv, "al", "/register", map[string]any{"public_key": testKey(3), "requested_address": "10.8.0.150"})
	if code/100 != 4 || !strings.Contains(body, "hub-only") {
		t.Fatalf("got %d %s; want a refusal", code, body)
	}
	if got := findByID(loadCC(t), "al").Address; got != "10.8.0.101" {
		t.Fatalf("address moved to %s", got)
	}
	// Asking for the address it already has is not a change.
	if code, body := postAs(t, srv, "al", "/register", map[string]any{"public_key": testKey(3), "requested_address": "10.8.0.101"}); code != 200 {
		t.Fatalf("own address refused: %d %s", code, body)
	}
	// Mesh clients still may.
	if code, body := postAs(t, srv, "n1", "/register", map[string]any{"public_key": testKey(1), "requested_address": "10.8.0.40"}); code != 200 {
		t.Fatalf("mesh client refused: %d %s", code, body)
	}
}

func TestStoredIdentityIsWhatWgAccepts(t *testing.T) {
	srv := savedFixture(t)
	good := testKey(0)
	sloppy := good[:42] + "B=" // same key, trailing bits `wg` refuses
	for _, path := range []string{"/register", "/heartbeat"} {
		if code, body := postAs(t, srv, "al", path, map[string]any{"public_key": sloppy}); code != 200 {
			t.Fatalf("%s: %d %s", path, code, body)
		}
		if got := findByID(loadCC(t), "al").PublicKey; got != good {
			t.Errorf("%s stored %q; want %q", path, got, good)
		}
		for _, port := range []int{-1, 65536} {
			if code, _ := postAs(t, srv, "al", path, map[string]any{"public_key": good, "listen_port": port}); code != 400 {
				t.Errorf("%s accepted listen_port %d: %d", path, port, code)
			}
		}
	}
}

// Without the bump, mesh peers keep whatever key they were last sent.
func TestHeartbeatKeyChangeReachesPeers(t *testing.T) {
	srv := savedFixture(t)
	if code, body := postAs(t, srv, "n1", "/heartbeat", map[string]any{"public_key": testKey(50)}); code != 200 {
		t.Fatalf("%d %s", code, body)
	}
	if c := findByID(loadCC(t), "n1"); c.PublicKey != testKey(50) || c.UpdatedAt == "" {
		t.Fatalf("key %q, UpdatedAt %q", c.PublicKey, c.UpdatedAt)
	}
}

// Whoever held the old token may have registered a key with it.
func TestRegenTokenEvictsTheRegisteredKey(t *testing.T) {
	savedFixture(t)
	if _, err := NewStore().RegenToken("node1"); err != nil {
		t.Fatal(err)
	}
	cc := loadCC(t)
	if c := findByName(cc, "node1"); c.PublicKey != "" || c.Endpoint != "" {
		t.Fatalf("still registered: key %q endpoint %q", c.PublicKey, c.Endpoint)
	}
	if _, ok := peersByID(buildPeers(cc, "n2"))["n1"]; ok {
		t.Fatal("node2 is still sent the old key")
	}
}

func TestFirewallSpecSources(t *testing.T) {
	cc := accessFixture()
	cc.Clients = append(cc.Clients,
		&config.Client{ID: "bl", Name: "blocked", PublicKey: "k", Address: "10.8.0.13", Blacklisted: true, Routes: []string{"10.42.3.0/24"}},
		&config.Client{ID: "un", Name: "unregistered", Address: "10.8.0.14"})
	spec := firewallSpec(cc)
	pfx := func(in ...string) (out []netip.Prefix) {
		for _, s := range in {
			out = append(out, netip.MustParsePrefix(s))
		}
		return out
	}
	if want := pfx("10.8.0.11/32", "10.8.0.12/32"); !reflect.DeepEqual(spec.Members, want) {
		t.Errorf("Members = %v; want %v", spec.Members, want)
	}
	if want := pfx("10.42.1.0/24", "10.42.2.0/24"); !reflect.DeepEqual(spec.Carried, want) {
		t.Errorf("Carried = %v; want %v", spec.Carried, want)
	}
}

// Hub-only clients only dial out, and what they register must not reach `wg`.
func TestHubOnlyEndpointIsNotProgrammed(t *testing.T) {
	cc := accessFixture()
	findByID(cc, "al").Endpoint = "nope.invalid:51820"
	findByID(cc, "n1").Endpoint = "203.0.113.5:51820"
	iface, err := desiredInterface(cc, true)
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range iface.Peers {
		if p.PublicKey == "alpub" && p.Endpoint != "" {
			t.Errorf("alice's endpoint programmed: %q", p.Endpoint)
		}
		if p.PublicKey == "n1pub" && p.Endpoint != "203.0.113.5:51820" {
			t.Errorf("node1's endpoint = %q", p.Endpoint)
		}
	}
}

// `wg` refuses a whole config over one line it can't use, so each peer is
// checked on its own.
func TestVetPeers(t *testing.T) {
	lookup := func(_ context.Context, host string) ([]netip.Addr, error) {
		if host == "node.example" {
			return []netip.Addr{netip.MustParseAddr("::ffff:203.0.113.9")}, nil
		}
		return nil, errors.New("no such host")
	}
	sloppy := testKey(0)[:42] + "B="
	got, problems := vetPeers([]wgctl.Peer{
		{PublicKey: testKey(1), Endpoint: "203.0.113.5:51820"},
		{PublicKey: testKey(2), Endpoint: "node.example:51820"},
		{PublicKey: testKey(3), Endpoint: "nope.invalid:51820"},
		{PublicKey: testKey(4), Endpoint: "203.0.113.5:0"},
		{PublicKey: testKey(5), Endpoint: "[fe80::1%#]:51820"},
		{PublicKey: testKey(6), Endpoint: ""},
		{PublicKey: sloppy},
		{PublicKey: "not a key", AllowedIPs: []string{"10.8.0.77/32"}},
	}, lookup)
	want := []wgctl.Peer{
		{PublicKey: testKey(1), Endpoint: "203.0.113.5:51820"},
		{PublicKey: testKey(2), Endpoint: "203.0.113.9:51820"},
		{PublicKey: testKey(3)},
		{PublicKey: testKey(4)},
		{PublicKey: testKey(5)},
		{PublicKey: testKey(6)},
		{PublicKey: testKey(0)},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got  %+v\nwant %+v", got, want)
	}
	all := strings.Join(problems, "\n")
	if len(problems) != 4 || !strings.Contains(all, "nope.invalid") || !strings.Contains(all, "10.8.0.77/32") {
		t.Fatalf("problems:\n%s", all)
	}
}

// order records what reconcile does to the host, in order.
type order struct {
	events  []string
	nftErr  error
	wireErr error
}

func (o *order) service() *Service {
	s := NewService(log.New(&bytes.Buffer{}, "", 0))
	peers := func(i wgctl.Interface) string { return strings.Repeat("p", len(i.Peers)) }
	s.fw = enforcer{
		available: func() bool { return true },
		apply: func(sp firewall.Spec) error {
			o.events = append(o.events, "nft "+strings.Repeat("c", len(sp.Clients)))
			return o.nftErr
		},
		forward: func(bool) (bool, error) { return false, nil },
		routes:  func(string, []string) error { return nil },
		narrow:  func(i wgctl.Interface) error { o.events = append(o.events, "narrow "+peers(i)); return nil },
		wire:    func(i wgctl.Interface) error { o.events = append(o.events, "wire "+peers(i)); return o.wireErr },
	}
	return s
}

func (o *order) take() string {
	out := strings.Join(o.events, ", ")
	o.events = nil
	return out
}

// Access is taken away before the firewall stops covering it, and given only
// once the firewall covers it.
func TestReconcileOrder(t *testing.T) {
	savedFixture(t)
	o := &order{}
	s := o.service()
	s.reconcile()
	if got := o.take(); got != "narrow pppp, nft cc, wire pppp" {
		t.Fatalf("with hub-only clients: %s", got)
	}

	o.nftErr = errors.New("boom")
	s.reconcile()
	if got := o.take(); got != "narrow pppp, nft cc, wire pp" {
		t.Fatalf("firewall failing: %s", got)
	}
	o.nftErr = nil

	// The last hub-only clients go while WireGuard refuses the config: the
	// table must stay until the interface matches the registry.
	for _, n := range []string{"alice", "bob"} {
		if err := NewStore().SetBlacklist(n, true); err != nil {
			t.Fatal(err)
		}
	}
	o.wireErr = errors.New("Configuration parsing error")
	s.reconcile()
	if got := o.take(); got != "narrow pp, wire pp" {
		t.Fatalf("no hub-only clients, WireGuard failing: %s", got)
	}
	o.wireErr = nil
	s.reconcile()
	if got := o.take(); got != "narrow pp, wire pp, nft " {
		t.Fatalf("no hub-only clients: %s", got)
	}
}
