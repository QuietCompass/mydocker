//go:build linux && mydocker_rootful

package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/nftables"
	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"

	v1 "mydocker/api/runtime/v1"
	"mydocker/internal/cgroupv2"
	"mydocker/internal/domain"
	"mydocker/internal/isolation"
	networkpkg "mydocker/internal/network"
	"mydocker/internal/operation"
	"mydocker/internal/provider"
	"mydocker/internal/slim"
	clientapi "mydocker/pkg/client"
)

const (
	rootfulM4CNetworkConfigEnvironment = "MYDOCKER_ROOTFUL_NETWORK_CONFIG"
	rootfulM4CRuntimeName              = "rc"
	rootfulM4CFaultRuntimeName         = "rf"
	rootfulM4CNetworkID                = provider.OpaqueID("m4c-rootful")
	rootfulM4CBridgeName               = "mdbr0"
	rootfulM4CBridgeAlias              = "mydocker-m4c-rootful-operator"
	rootfulM4CFirewallPrefix           = "mdm4c"
	rootfulM4CPrefix                   = "198.18.64.0/24"
	rootfulM4CGateway                  = "198.18.64.1"
	rootfulM4CControlPublishAddress    = "198.18.64.1"
	rootfulM4CPreviewPublishAddress    = "198.18.64.1"
	rootfulM4CProbePath                = "/bin/mydocker-m4c-probe"
	rootfulM4CControlHostPort          = 28080
	rootfulM4CPreviewHostPort          = 28081
	rootfulM4CConflictHostPort         = 28082
	rootfulM4CUDPControlHostPort       = 28083
	rootfulM4CUDPPreviewHostPort       = 28084
	rootfulM4CControlContainerPort     = 18080
	rootfulM4CPreviewContainerPort     = 18081
	rootfulM4CUDPControlContainerPort  = 18082
	rootfulM4CUDPPreviewContainerPort  = 18083
	rootfulM4CSinkHostName             = "m4csinkh0"
	rootfulM4CSinkPeerName             = "m4csinkp0"
	rootfulM4CSinkHostAddress          = "198.19.0.1"
	rootfulM4CAllowedAddress           = "198.19.0.2"
	rootfulM4CPrivateAddress           = "10.123.0.2"
	rootfulM4CLinkLocalAddress         = "169.254.169.254"
	rootfulM4CMetadataAddress          = "100.100.100.200"
	rootfulM4CEgressPort               = 28443
	rootfulM4CUDPEgressPort            = 28444
	rootfulM4CStressIterations         = 12
	rootfulM4CDNS                      = "203.0.113.53"

	// These bound correctness waits on the disposable guest; neither is a
	// latency assertion or a benchmark acceptance threshold.
	rootfulM4CRequestTimeout     = 30 * time.Second
	rootfulM4CConcurrencyTimeout = 2 * time.Minute
)

// rootfulM4CTopology is the exact operator-owned topology accepted by the
// formal suite; the bridge and global sysctls remain outside daemon ownership.
type rootfulM4CTopology struct {
	ConfigPath string
	Config     networkpkg.Config
}

// rootfulM4CFirewallFaultHost delegates every production HostOps method except
// the firewall acquisition point. Returning a proven no-effect error there
// forces engine rollback after real allocation/link/bridge/address receipts.
type rootfulM4CFirewallFaultHost struct {
	networkpkg.HostOps
	calls *atomic.Int32
}

// EnsureFirewall injects a proven no-effect fault at the production firewall
// boundary after the preceding network resources have been acquired.
func (host *rootfulM4CFirewallFaultHost) EnsureFirewall(context.Context, networkpkg.FirewallSpec) (networkpkg.HostEvidence, error) {
	host.calls.Add(1)
	return networkpkg.HostEvidence{}, provider.MarkNoEffect(errors.New("injected rootful M4C firewall acquisition failure before nftables mutation"))
}

// rootfulM4CHostInventory is a bounded independent observation of only the
// link aliases and nftables names reserved by the M4C production adapter.
type rootfulM4CHostInventory struct {
	Links  map[string]string
	Tables map[string]string
}

// rootfulM4CSink owns one disposable test-only routed namespace and listener
// used to prove that allow and deny decisions reach a genuinely remote socket.
type rootfulM4CSink struct {
	namespace    netns.NsHandle
	listener     net.Listener
	udpListeners []net.PacketConn

	mu          sync.Mutex
	accepted    map[string]int
	udpAccepted map[string]int
	closed      bool
}

// rootfulM4CWorkloadObservation contains the namespace, address, route, and
// policy facts emitted from inside one real Container Attempt.
type rootfulM4CWorkloadObservation struct {
	Namespace        string
	Address          string
	Gateway          string
	Loopback         string
	DNS              string
	RawSpoofSent     string
	PeerIPv6Disabled string
	Egress           map[string]string
}

// TestRootfulM4CProductionNetworkAcceptance exercises M4C only through the
// production daemon, HTTP/JSON UDS, and pkg/client after every disposable-VM
// and network-specific read-only preflight has passed. It deliberately covers
// correctness, recovery, conflicts, rollback, foreign-object refusal, and a
// bounded churn run without treating elapsed time as benchmark evidence.
func TestRootfulM4CProductionNetworkAcceptance(t *testing.T) {
	environment, topology, manager, baseline := preflightRootfulM4C(t)
	t.Cleanup(func() {
		current, err := inspectRootfulM4CHostInventory(topology.Config)
		if err != nil {
			t.Errorf("inspect final M4C host inventory: %v", err)
			return
		}
		if !reflect.DeepEqual(current, baseline) {
			t.Errorf("M4C suite left owned host residue: current=%+v baseline=%+v", current, baseline)
		}
	})

	runRoot, err := os.MkdirTemp(environment.WorkRoot, "m4c-run-")
	if err != nil {
		t.Fatalf("create isolated M4C evidence root after preflight: %v", err)
	}
	if err := os.Chmod(runRoot, 0o700); err != nil {
		t.Fatalf("restrict isolated M4C evidence root: %v", err)
	}
	t.Logf("M4C rootful evidence root (retained for inspection): %s", runRoot)

	probePath := buildRootfulM4CProbe(t, environment, runRoot)
	sink := prepareRootfulM4CSink(t)
	harness := newRootfulM4CDaemonHarness(t, environment, topology, runRoot)
	cleaned := false
	t.Cleanup(func() {
		cleanupRootfulM4CAcceptance(harness, &cleaned)
	})

	startContext, cancelStart := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancelStart()
	if err := harness.Start(startContext); err != nil {
		t.Fatalf("start M4C production daemon: %v", err)
	}

	if !t.Run("bridge_policy_identity_reopen_and_revoke", func(t *testing.T) {
		runRootfulM4CBridgeLifecycle(t, harness, topology, sink, probePath, manager)
	}) {
		return
	}
	if !t.Run("explicit_default_deny", func(t *testing.T) {
		runRootfulM4CDefaultDeny(t, harness, topology, sink, probePath)
	}) {
		return
	}
	if !t.Run("concurrent_unique_allocation_and_port_conflict", func(t *testing.T) {
		runRootfulM4CConcurrency(t, harness, topology)
	}) {
		return
	}
	if !t.Run("foreign_replacement_is_not_deleted", func(t *testing.T) {
		runRootfulM4CForeignReplacement(t, harness, topology)
	}) {
		return
	}
	if !t.Run("bounded_network_churn", func(t *testing.T) {
		runRootfulM4CStress(t, harness, topology)
	}) {
		return
	}

	for _, protocol := range []string{"tcp", "udp"} {
		for _, address := range []string{rootfulM4CPrivateAddress, rootfulM4CLinkLocalAddress, rootfulM4CMetadataAddress} {
			if got := sink.AcceptedProtocol(protocol, address); got != 0 {
				t.Fatalf("%s %s deny probe reached the sink %d times", protocol, address, got)
			}
		}
		if got := sink.AcceptedProtocol(protocol, rootfulM4CAllowedAddress); got != 2 {
			t.Fatalf("allowed %s endpoint accepted %d probes, want one from each primary Attempt", protocol, got)
		}
	}

	client := harness.Client()
	listed, err := client.ListSandboxes(context.Background())
	if err != nil || len(listed.Sandboxes) != 0 {
		t.Fatalf("ListSandboxes after all scenarios = %d, error=%v, want empty", len(listed.Sandboxes), err)
	}
	assertNoRootfulM4COwnedHostObjects(t, topology.Config)
	if err := inspectRootfulM4CNetworkPreflight(topology.Config); err != nil {
		t.Fatalf("operator-managed bridge or network preflight state changed: %v", err)
	}
	if err := requireEmptyRootfulCgroupRoot(environment.CgroupRoot); err != nil {
		t.Fatalf("M4C suite left cgroup residue before daemon shutdown: %v", err)
	}

	stopContext, cancelStop := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancelStop()
	if err := harness.Stop(stopContext); err != nil {
		t.Fatalf("stop M4C production daemon: %v", err)
	}
	if err := sink.Close(); err != nil {
		t.Fatalf("remove exact M4C test sink: %v", err)
	}
	cleaned = true

	var firewallFaultCalls atomic.Int32
	faultHarness := newRootfulM4CFaultDaemonHarness(t, environment, topology, runRoot, &firewallFaultCalls)
	faultCleaned := false
	t.Cleanup(func() {
		cleanupRootfulM4CAcceptance(faultHarness, &faultCleaned)
	})
	faultStartContext, cancelFaultStart := context.WithTimeout(context.Background(), 30*time.Second)
	if err := faultHarness.Start(faultStartContext); err != nil {
		cancelFaultStart()
		t.Fatalf("start M4C firewall-fault production daemon: %v", err)
	}
	cancelFaultStart()
	if !t.Run("late_firewall_failure_rollback_and_exact_replay", func(t *testing.T) {
		runRootfulM4CRollback(t, faultHarness, topology, &firewallFaultCalls)
	}) {
		return
	}
	faultStopContext, cancelFaultStop := context.WithTimeout(context.Background(), 20*time.Second)
	if err := faultHarness.Stop(faultStopContext); err != nil {
		cancelFaultStop()
		t.Fatalf("stop M4C firewall-fault production daemon: %v", err)
	}
	cancelFaultStop()
	faultCleaned = true
	assertNoRootfulM4COwnedHostObjects(t, topology.Config)
	if err := requireEmptyRootfulCgroupRoot(environment.CgroupRoot); err != nil {
		t.Fatalf("M4C firewall-fault scenario left cgroup residue: %v", err)
	}
}

// preflightRootfulM4C applies the shared three-part opt-in and all read-only
// kernel, path, bridge, nftables, and clean-baseline checks before any test
// directory, helper, namespace, link, daemon, cgroup, or process is created.
func preflightRootfulM4C(t *testing.T) (rootfulTestEnvironment, rootfulM4CTopology, *cgroupv2.Manager, rootfulM4CHostInventory) {
	t.Helper()
	environment, enabled, err := loadRootfulTestEnvironment(os.LookupEnv)
	if err != nil {
		t.Fatalf("M4C rootful safety gate rejected invocation before mutation: %v", err)
	}
	if !enabled {
		t.Skipf("set %s=1 only inside the documented disposable M4C rootful VM workflow", rootfulEnableEnvironment)
	}
	preflightConfig := isolation.DefaultPreflightConfig()
	preflightConfig.CgroupRoot = environment.CgroupRoot
	preflightConfig.ForPrivilegedTest = true
	preflightConfig.AllowPrivilegedTest = true
	preflightConfig.DisposableEnvironment = true
	if err := isolation.ValidatePrivilegedTest(preflightConfig); err != nil {
		t.Fatalf("validate M4C privileged-test policy before mutation: %v", err)
	}
	report, err := isolation.PreflightSystem(context.Background(), preflightConfig)
	if err != nil {
		t.Fatalf("read-only M4C privileged host preflight failed before mutation: %v", err)
	}
	if !report.PrivilegedTestAllowed || !report.Rootful || !report.CgroupV2 || !report.Pidfd {
		t.Fatalf("read-only M4C privileged host preflight report is incomplete: %+v", report)
	}
	if err := validateRootfulTestPaths(environment); err != nil {
		t.Fatalf("validate dedicated M4C rootful paths before mutation: %v", err)
	}
	for _, runtimeName := range []string{rootfulM4CRuntimeName, rootfulM4CFaultRuntimeName} {
		if _, err := os.Lstat(filepath.Join(environment.WorkRoot, runtimeName)); err == nil {
			t.Fatalf("reserved M4C runtime path %q already exists", runtimeName)
		} else if !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("inspect reserved M4C runtime path %q: %v", runtimeName, err)
		}
	}

	configPath, present := os.LookupEnv(rootfulM4CNetworkConfigEnvironment)
	if !present || configPath == "" {
		t.Fatalf("%s is required for the formal M4C suite", rootfulM4CNetworkConfigEnvironment)
	}
	if err := validateRootfulM4CConfigPath(environment.WorkRoot, configPath); err != nil {
		t.Fatalf("validate operator M4C network config before mutation: %v", err)
	}
	configs, err := loadNetworkConfigs(configPath)
	if err != nil {
		t.Fatalf("read operator M4C network config before mutation: %v", err)
	}
	if len(configs) != 1 {
		t.Fatalf("formal M4C config contains %d networks, want exactly one", len(configs))
	}
	if err := validateRootfulM4CConfig(configs[0]); err != nil {
		t.Fatalf("operator M4C network config is outside the formal topology: %v", err)
	}
	topology := rootfulM4CTopology{ConfigPath: configPath, Config: configs[0].Clone()}
	if err := inspectRootfulM4CNetworkPreflight(topology.Config); err != nil {
		t.Fatalf("read-only M4C network-specific preflight failed before mutation: %v", err)
	}

	manager, err := cgroupv2.NewManager(cgroupv2.Config{Root: environment.CgroupRoot}, cgroupv2.OSFileSystem{}, cgroupv2.LinuxHostProbe{})
	if err != nil {
		t.Fatalf("construct read-only M4C cgroup verifier before mutation: %v", err)
	}
	if err := manager.Preflight(context.Background()); err != nil {
		t.Fatalf("verify delegated M4C cgroup controllers before mutation: %v", err)
	}
	if err := (slim.OSProcessFactory{}).Preflight(context.Background()); err != nil {
		t.Fatalf("verify M4C clone3 cgroup/pidfd launch support before mutation: %v", err)
	}
	if err := requireEmptyRootfulCgroupRoot(environment.CgroupRoot); err != nil {
		t.Fatalf("dedicated M4C cgroup root is not initially empty: %v", err)
	}
	baseline, err := inspectRootfulM4CHostInventory(topology.Config)
	if err != nil {
		t.Fatalf("capture clean M4C host baseline before mutation: %v", err)
	}
	if len(baseline.Links) != 0 || len(baseline.Tables) != 0 {
		t.Fatalf("M4C host baseline already contains owned objects: %+v", baseline)
	}
	for _, name := range []string{rootfulM4CSinkHostName, rootfulM4CSinkPeerName} {
		if _, err := netlink.LinkByName(name); err == nil {
			t.Fatalf("reserved test sink link %q already exists", name)
		} else if !rootfulM4CLinkNotFound(err) {
			t.Fatalf("inspect reserved test sink link %q: %v", name, err)
		}
	}
	t.Cleanup(func() {
		if err := requireEmptyRootfulCgroupRoot(environment.CgroupRoot); err != nil {
			t.Errorf("M4C rootful suite left cgroup residue: %v", err)
		}
	})
	return environment, topology, manager, baseline
}

// validateRootfulM4CConfigPath restricts the daemon catalog to one exact
// root-owned, private, non-symlink file below the disposable work root.
func validateRootfulM4CConfigPath(workRoot, configPath string) error {
	if !cleanAbsoluteRootfulPath(configPath) {
		return errors.New("network config must be a clean absolute non-root path")
	}
	if err := requirePathBeneath(workRoot, configPath, "M4C network config"); err != nil {
		return err
	}
	if err := requireRootOwnedRegular(configPath, false); err != nil {
		return err
	}
	if err := requireNoSymlinkTraversal(configPath, "M4C network config"); err != nil {
		return err
	}
	info, err := os.Lstat(configPath)
	if err != nil {
		return err
	}
	if info.Mode().Perm() != 0o600 {
		return fmt.Errorf("M4C network config mode is %#o, want 0600", info.Mode().Perm())
	}
	return nil
}

// validateRootfulM4CConfig locks formal evidence to one documentation-only
// benchmark range, one operator bridge identity, and one reachable test sink.
func validateRootfulM4CConfig(config networkpkg.Config) error {
	wantEgress := []domain.EgressEndpoint{
		{IPv4Address: rootfulM4CAllowedAddress, Protocol: "tcp", Port: rootfulM4CEgressPort},
		{IPv4Address: rootfulM4CAllowedAddress, Protocol: "udp", Port: rootfulM4CUDPEgressPort},
	}
	if config.NetworkID != rootfulM4CNetworkID || config.IPv4CIDR != rootfulM4CPrefix || config.Gateway != rootfulM4CGateway ||
		config.BridgeName != rootfulM4CBridgeName || config.BridgeOwnerAlias != rootfulM4CBridgeAlias || config.FirewallTable != rootfulM4CFirewallPrefix {
		return errors.New("network ID, CIDR, gateway, bridge identity, or firewall prefix differs from the formal M4C contract")
	}
	if len(config.ReservedAddresses) != 0 || config.AllowWildcardPreview ||
		!reflect.DeepEqual(config.ControlPublishAddresses, []string{rootfulM4CControlPublishAddress}) ||
		!reflect.DeepEqual(config.ControlPublishPorts, []networkpkg.PublishPort{{Protocol: "tcp", Port: rootfulM4CControlHostPort}, {Protocol: "tcp", Port: rootfulM4CConflictHostPort}, {Protocol: "udp", Port: rootfulM4CUDPControlHostPort}}) ||
		!reflect.DeepEqual(config.PreviewPublishAddresses, []string{rootfulM4CPreviewPublishAddress}) ||
		!reflect.DeepEqual(config.PreviewPublishPorts, []networkpkg.PublishPort{{Protocol: "tcp", Port: rootfulM4CPreviewHostPort}, {Protocol: "udp", Port: rootfulM4CUDPPreviewHostPort}}) ||
		!reflect.DeepEqual(config.AllowedEgress, wantEgress) {
		return errors.New("formal M4C publication or egress policy differs from the closed expected set")
	}
	return nil
}

// inspectRootfulM4CNetworkPreflight verifies the operator bridge and global
// forwarding/IPv6 policy by read only, then confirms nftables can be listed.
func inspectRootfulM4CNetworkPreflight(config networkpkg.Config) error {
	for _, path := range []string{"/proc/sys/net/ipv4/ip_forward", "/proc/sys/net/ipv6/conf/all/disable_ipv6", "/proc/sys/net/ipv6/conf/default/disable_ipv6", filepath.Join("/proc/sys/net/ipv6/conf", config.BridgeName, "disable_ipv6")} {
		payload, err := os.ReadFile(path)
		if err != nil {
			return fmt.Errorf("read %s: %w", path, err)
		}
		if strings.TrimSpace(string(payload)) != "1" {
			return fmt.Errorf("%s must equal 1", path)
		}
	}
	handle, err := netlink.NewHandle()
	if err != nil {
		return fmt.Errorf("open host rtnetlink handle: %w", err)
	}
	defer handle.Delete()
	bridge, err := handle.LinkByName(config.BridgeName)
	if err != nil {
		return fmt.Errorf("inspect operator bridge: %w", err)
	}
	attributes := bridge.Attrs()
	if bridge.Type() != "bridge" || attributes == nil || attributes.Alias != config.BridgeOwnerAlias || attributes.Flags&net.FlagUp == 0 {
		return errors.New("operator bridge kind, alias, or up state differs")
	}
	addresses, err := handle.AddrList(bridge, netlink.FAMILY_V4)
	if err != nil {
		return fmt.Errorf("inspect operator bridge addresses: %w", err)
	}
	if len(addresses) != 1 || addresses[0].IPNet == nil || addresses[0].IPNet.String() != rootfulM4CGateway+"/24" {
		return fmt.Errorf("operator bridge addresses = %v, want only %s/24", addresses, rootfulM4CGateway)
	}
	if _, err := (&nftables.Conn{}).ListTables(); err != nil {
		return fmt.Errorf("list nftables tables: %w", err)
	}
	if err := requireNoRootfulM4CPublishListeners(config); err != nil {
		return err
	}
	return nil
}

type rootfulM4CPublishSocketKey struct {
	protocol string
	port     uint16
}

// requireNoRootfulM4CPublishListeners makes the formal operator precondition
// observable immediately before mutation. It is intentionally only a
// read-only snapshot: production still does not claim a crash-spanning or
// race-free host listener lease.
func requireNoRootfulM4CPublishListeners(config networkpkg.Config) error {
	targets := make(map[rootfulM4CPublishSocketKey]map[netip.Addr]struct{})
	addTargets := func(addresses []string, ports []networkpkg.PublishPort) error {
		for _, rawAddress := range addresses {
			address, err := netip.ParseAddr(rawAddress)
			if err != nil || !address.Is4() || address.String() != rawAddress {
				return fmt.Errorf("formal publish address %q is not canonical IPv4", rawAddress)
			}
			for _, publishPort := range ports {
				key := rootfulM4CPublishSocketKey{protocol: publishPort.Protocol, port: uint16(publishPort.Port)}
				if targets[key] == nil {
					targets[key] = make(map[netip.Addr]struct{})
				}
				targets[key][address] = struct{}{}
			}
		}
		return nil
	}
	if err := addTargets(config.ControlPublishAddresses, config.ControlPublishPorts); err != nil {
		return err
	}
	if err := addTargets(config.PreviewPublishAddresses, config.PreviewPublishPorts); err != nil {
		return err
	}
	tables := []struct {
		path     string
		protocol string
		ipv6     bool
	}{
		{path: "/proc/net/tcp", protocol: "tcp"},
		{path: "/proc/net/tcp6", protocol: "tcp", ipv6: true},
		{path: "/proc/net/udp", protocol: "udp"},
		{path: "/proc/net/udp6", protocol: "udp", ipv6: true},
	}
	for _, table := range tables {
		hasTargets := false
		for key := range targets {
			if key.protocol == table.protocol {
				hasTargets = true
				break
			}
		}
		if !hasTargets {
			continue
		}
		handle, err := os.Open(table.path)
		if err != nil {
			return fmt.Errorf("open publish-listener table %s: %w", table.path, err)
		}
		conflict, inspectErr := rootfulM4CProcSocketConflict(handle, table.protocol, table.ipv6, targets)
		closeErr := handle.Close()
		if inspectErr != nil {
			return errors.Join(fmt.Errorf("inspect publish-listener table %s: %w", table.path, inspectErr), closeErr)
		}
		if closeErr != nil {
			return fmt.Errorf("close publish-listener table %s: %w", table.path, closeErr)
		}
		if conflict != "" {
			return fmt.Errorf("formal publish address/port already has a host listener: %s in %s", conflict, table.path)
		}
	}
	return nil
}

// rootfulM4CProcSocketConflict parses the stable fields exported by
// /proc/net/{tcp,udp}{,6}. TCP considers only LISTEN rows; any matching UDP
// bind conflicts. An IPv4 or IPv6 wildcard is conservatively treated as a
// conflict with every authorized IPv4 address on the same transport port.
func rootfulM4CProcSocketConflict(reader io.Reader, protocol string, ipv6 bool, targets map[rootfulM4CPublishSocketKey]map[netip.Addr]struct{}) (string, error) {
	scanner := bufio.NewScanner(reader)
	line := 0
	for scanner.Scan() {
		line++
		fields := strings.Fields(scanner.Text())
		if line == 1 && len(fields) > 0 && fields[0] == "sl" {
			continue
		}
		if len(fields) < 4 {
			return "", fmt.Errorf("line %d has %d fields, want at least 4", line, len(fields))
		}
		if protocol == "tcp" && fields[3] != "0A" {
			continue
		}
		local := strings.Split(fields[1], ":")
		if len(local) != 2 {
			return "", fmt.Errorf("line %d has invalid local endpoint %q", line, fields[1])
		}
		portValue, err := strconv.ParseUint(local[1], 16, 16)
		if err != nil {
			return "", fmt.Errorf("line %d has invalid local port %q: %w", line, local[1], err)
		}
		key := rootfulM4CPublishSocketKey{protocol: protocol, port: uint16(portValue)}
		authorizedAddresses := targets[key]
		if len(authorizedAddresses) == 0 {
			continue
		}
		address, err := parseRootfulM4CProcAddress(local[0], ipv6)
		if err != nil {
			return "", fmt.Errorf("line %d has invalid local address %q: %w", line, local[0], err)
		}
		unmapped := address.Unmap()
		_, exact := authorizedAddresses[unmapped]
		if address.IsUnspecified() || unmapped.IsUnspecified() || exact {
			return protocol + "/" + strconv.FormatUint(portValue, 10) + "@" + address.String(), nil
		}
	}
	if err := scanner.Err(); err != nil {
		return "", err
	}
	return "", nil
}

func parseRootfulM4CProcAddress(raw string, ipv6 bool) (netip.Addr, error) {
	wantLength := 8
	wordCount := 1
	if ipv6 {
		wantLength = 32
		wordCount = 4
	}
	if len(raw) != wantLength {
		return netip.Addr{}, fmt.Errorf("hex address length is %d, want %d", len(raw), wantLength)
	}
	var bytes [16]byte
	for word := 0; word < wordCount; word++ {
		value, err := strconv.ParseUint(raw[word*8:(word+1)*8], 16, 32)
		if err != nil {
			return netip.Addr{}, err
		}
		for index := 0; index < 4; index++ {
			bytes[word*4+index] = byte(value >> (8 * index))
		}
	}
	if ipv6 {
		return netip.AddrFrom16(bytes), nil
	}
	return netip.AddrFrom4([4]byte{bytes[0], bytes[1], bytes[2], bytes[3]}), nil
}

// inspectRootfulM4CHostInventory detects owned markers and suspicious mh-name
// residue even when creation failed before alias publication. Lookup prefixes
// are only leak evidence, never cleanup authority; nft keys include family.
func inspectRootfulM4CHostInventory(config networkpkg.Config) (rootfulM4CHostInventory, error) {
	inventory := rootfulM4CHostInventory{Links: make(map[string]string), Tables: make(map[string]string)}
	links, err := netlink.LinkList()
	if err != nil {
		return rootfulM4CHostInventory{}, fmt.Errorf("list host links: %w", err)
	}
	for _, link := range links {
		attributes := link.Attrs()
		if attributes != nil && (strings.HasPrefix(attributes.Alias, "mydocker:m4c:v1:host:") || strings.HasPrefix(attributes.Name, "mh")) {
			inventory.Links[attributes.Name] = attributes.Alias
		}
	}
	tables, err := (&nftables.Conn{}).ListTables()
	if err != nil {
		return rootfulM4CHostInventory{}, fmt.Errorf("list nftables tables: %w", err)
	}
	prefix := config.FirewallTable + "_"
	for _, table := range tables {
		if strings.HasPrefix(table.Name, prefix) {
			inventory.Tables[fmt.Sprintf("%d/%s", table.Family, table.Name)] = fmt.Sprint(table.Family)
		}
	}
	return inventory, nil
}

// assertNoRootfulM4COwnedHostObjects requires the exact clean host baseline
// after a scenario, including both veth ownership aliases and nftables tables.
func assertNoRootfulM4COwnedHostObjects(t *testing.T, config networkpkg.Config) {
	t.Helper()
	inventory, err := inspectRootfulM4CHostInventory(config)
	if err != nil {
		t.Fatalf("inspect M4C owned host objects: %v", err)
	}
	if len(inventory.Links) != 0 || len(inventory.Tables) != 0 {
		t.Fatalf("M4C owned host objects remain: %+v", inventory)
	}
}

// rootfulM4CLinkNotFound recognizes only netlink's typed absence result.
func rootfulM4CLinkNotFound(err error) bool {
	var notFound netlink.LinkNotFoundError
	return errors.As(err, &notFound)
}

// prepareRootfulM4CSink creates a routed namespace only after every preflight
// has passed, starts real TCP and per-address UDP listeners there, and
// registers exact cleanup.
func prepareRootfulM4CSink(t *testing.T) *rootfulM4CSink {
	t.Helper()
	namespace, err := newRootfulM4CNetworkNamespace()
	if err != nil {
		t.Fatalf("create M4C test sink namespace after preflight: %v", err)
	}
	sink := &rootfulM4CSink{
		namespace: namespace, accepted: make(map[string]int), udpAccepted: make(map[string]int),
	}
	completed := false
	defer func() {
		if !completed {
			_ = sink.Close()
		}
	}()
	if err := configureRootfulM4CSink(namespace); err != nil {
		t.Fatalf("configure M4C test sink: %v", err)
	}
	listener, err := listenRootfulM4CNamespace(namespace, net.JoinHostPort("0.0.0.0", fmt.Sprint(rootfulM4CEgressPort)))
	if err != nil {
		t.Fatalf("listen inside M4C test sink namespace: %v", err)
	}
	sink.listener = listener
	go sink.serve()
	for _, address := range []string{rootfulM4CAllowedAddress, rootfulM4CPrivateAddress, rootfulM4CLinkLocalAddress, rootfulM4CMetadataAddress} {
		listener, err := listenRootfulM4CUDPNamespace(namespace, net.JoinHostPort(address, fmt.Sprint(rootfulM4CUDPEgressPort)))
		if err != nil {
			t.Fatalf("listen on UDP sink address %s: %v", address, err)
		}
		sink.udpListeners = append(sink.udpListeners, listener)
		go sink.serveUDP(address, listener)
	}
	verifyRootfulM4CSinkReachability(t, sink)
	sink.resetAccepted()
	t.Cleanup(func() {
		if err := sink.Close(); err != nil {
			t.Errorf("clean exact M4C test sink: %v", err)
		}
	})
	completed = true
	return sink
}

// verifyRootfulM4CSinkReachability proves every later denied destination has
// a real route and accepting socket before production Sandbox policy exists.
func verifyRootfulM4CSinkReachability(t *testing.T, sink *rootfulM4CSink) {
	t.Helper()
	for _, address := range []string{rootfulM4CAllowedAddress, rootfulM4CPrivateAddress, rootfulM4CLinkLocalAddress, rootfulM4CMetadataAddress} {
		connection, err := net.DialTimeout("tcp4", net.JoinHostPort(address, fmt.Sprint(rootfulM4CEgressPort)), 2*time.Second)
		if err != nil {
			t.Fatalf("prove test sink destination %s is reachable before policy: %v", address, err)
		}
		_ = connection.SetDeadline(time.Now().Add(2 * time.Second))
		payload, readErr := io.ReadAll(io.LimitReader(connection, 128))
		closeErr := connection.Close()
		if readErr != nil || closeErr != nil || string(payload) != "MYDOCKER_M4C_EGRESS_OK\n" {
			t.Fatalf("test sink destination %s response=%q read=%v close=%v", address, payload, readErr, closeErr)
		}
		payload, err = dialRootfulM4CUDP("udp4", net.JoinHostPort(address, fmt.Sprint(rootfulM4CUDPEgressPort)), "MYDOCKER_M4C_EGRESS_PROBE\n", 2*time.Second)
		if err != nil || string(payload) != "MYDOCKER_M4C_EGRESS_UDP_OK\n" {
			t.Fatalf("test UDP sink destination %s response=%q error=%v", address, payload, err)
		}
	}
	deadline := time.Now().Add(2 * time.Second)
	for {
		complete := true
		for _, address := range []string{rootfulM4CAllowedAddress, rootfulM4CPrivateAddress, rootfulM4CLinkLocalAddress, rootfulM4CMetadataAddress} {
			if sink.Accepted(address) != 1 || sink.AcceptedProtocol("udp", address) != 1 {
				complete = false
			}
		}
		if complete {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("test sink did not observe every pre-policy destination: %+v", sink.acceptedSnapshot())
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// newRootfulM4CNetworkNamespace creates an anonymous namespace on a locked OS
// thread and restores the original thread namespace before returning its FD.
func newRootfulM4CNetworkNamespace() (netns.NsHandle, error) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	original, err := netns.Get()
	if err != nil {
		return netns.None(), fmt.Errorf("open original network namespace: %w", err)
	}
	defer original.Close()
	created, createErr := netns.New()
	restoreErr := netns.Set(original)
	if createErr != nil {
		return netns.None(), errors.Join(fmt.Errorf("unshare sink network namespace: %w", createErr), restoreErr)
	}
	if restoreErr != nil {
		_ = created.Close()
		return netns.None(), fmt.Errorf("restore original network namespace: %w", restoreErr)
	}
	return created, nil
}

// configureRootfulM4CSink installs one test-owned veth, four independently
// reachable destination addresses, and explicit host routes without shell use.
func configureRootfulM4CSink(namespace netns.NsHandle) (resultErr error) {
	if !namespace.IsOpen() {
		return errors.New("M4C sink namespace handle is closed")
	}
	host, err := netlink.NewHandle()
	if err != nil {
		return fmt.Errorf("open host netlink handle: %w", err)
	}
	defer host.Delete()
	veth := &netlink.Veth{
		LinkAttrs:     netlink.LinkAttrs{Name: rootfulM4CSinkHostName, Alias: "mydocker-m4c-test-sink-host"},
		PeerName:      rootfulM4CSinkPeerName,
		PeerNamespace: netlink.NsFd(int(namespace)),
	}
	if err := host.LinkAdd(veth); err != nil {
		return fmt.Errorf("create test sink veth: %w", err)
	}
	created := true
	defer func() {
		if !created || resultErr == nil {
			return
		}
		if link, lookupErr := host.LinkByName(rootfulM4CSinkHostName); lookupErr == nil && link.Attrs().Alias == "mydocker-m4c-test-sink-host" {
			resultErr = errors.Join(resultErr, host.LinkDel(link))
		}
	}()
	hostLink, err := host.LinkByName(rootfulM4CSinkHostName)
	if err != nil {
		return fmt.Errorf("inspect test sink host link: %w", err)
	}
	if err := host.LinkSetAlias(hostLink, "mydocker-m4c-test-sink-host"); err != nil {
		return fmt.Errorf("mark test sink host link: %w", err)
	}
	hostAddress, err := netlink.ParseAddr(rootfulM4CSinkHostAddress + "/30")
	if err != nil {
		return err
	}
	if err := host.AddrAdd(hostLink, hostAddress); err != nil {
		return fmt.Errorf("configure test sink host address: %w", err)
	}
	if err := host.LinkSetUp(hostLink); err != nil {
		return fmt.Errorf("raise test sink host link: %w", err)
	}

	target, err := netlink.NewHandleAt(namespace)
	if err != nil {
		return fmt.Errorf("open sink namespace netlink handle: %w", err)
	}
	defer target.Delete()
	peer, err := target.LinkByName(rootfulM4CSinkPeerName)
	if err != nil {
		return fmt.Errorf("inspect test sink peer: %w", err)
	}
	if err := target.LinkSetAlias(peer, "mydocker-m4c-test-sink-peer"); err != nil {
		return fmt.Errorf("mark test sink peer: %w", err)
	}
	for _, prefix := range []string{
		rootfulM4CAllowedAddress + "/30",
		rootfulM4CPrivateAddress + "/32",
		rootfulM4CLinkLocalAddress + "/32",
		rootfulM4CMetadataAddress + "/32",
	} {
		address, parseErr := netlink.ParseAddr(prefix)
		if parseErr != nil {
			return parseErr
		}
		if err := target.AddrAdd(peer, address); err != nil {
			return fmt.Errorf("configure sink address %s: %w", prefix, err)
		}
	}
	if err := target.LinkSetUp(peer); err != nil {
		return fmt.Errorf("raise test sink peer: %w", err)
	}
	if err := target.RouteAdd(&netlink.Route{LinkIndex: peer.Attrs().Index, Gw: net.ParseIP(rootfulM4CSinkHostAddress)}); err != nil {
		return fmt.Errorf("configure sink default route: %w", err)
	}
	for _, address := range []string{rootfulM4CPrivateAddress, rootfulM4CLinkLocalAddress, rootfulM4CMetadataAddress} {
		_, destination, parseErr := net.ParseCIDR(address + "/32")
		if parseErr != nil {
			return parseErr
		}
		route := &netlink.Route{LinkIndex: hostLink.Attrs().Index, Dst: destination, Gw: net.ParseIP(rootfulM4CAllowedAddress)}
		if err := host.RouteAdd(route); err != nil {
			return fmt.Errorf("configure host route to denied sink %s: %w", address, err)
		}
	}
	created = false
	return nil
}

// listenRootfulM4CNamespace creates a socket on a locked thread inside the
// supplied namespace, then restores the caller's namespace before returning.
func listenRootfulM4CNamespace(namespace netns.NsHandle, address string) (net.Listener, error) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	original, err := netns.Get()
	if err != nil {
		return nil, fmt.Errorf("open original namespace for sink listener: %w", err)
	}
	defer original.Close()
	if err := netns.Set(namespace); err != nil {
		return nil, fmt.Errorf("enter sink namespace for listener: %w", err)
	}
	listener, listenErr := net.Listen("tcp4", address)
	restoreErr := netns.Set(original)
	if restoreErr != nil && listener != nil {
		_ = listener.Close()
	}
	return listener, errors.Join(listenErr, restoreErr)
}

// listenRootfulM4CUDPNamespace creates one UDP socket on a locked thread
// inside the supplied namespace and restores the original namespace before
// returning the live packet connection.
func listenRootfulM4CUDPNamespace(namespace netns.NsHandle, address string) (net.PacketConn, error) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	original, err := netns.Get()
	if err != nil {
		return nil, fmt.Errorf("open original namespace for UDP sink listener: %w", err)
	}
	defer original.Close()
	if err := netns.Set(namespace); err != nil {
		return nil, fmt.Errorf("enter sink namespace for UDP listener: %w", err)
	}
	listener, listenErr := net.ListenPacket("udp4", address)
	restoreErr := netns.Set(original)
	if restoreErr != nil && listener != nil {
		_ = listener.Close()
	}
	return listener, errors.Join(listenErr, restoreErr)
}

// dialRootfulM4CUDP sends one bounded datagram and returns only the first
// bounded response, so success requires a real request/response exchange.
func dialRootfulM4CUDP(network, address, request string, timeout time.Duration) ([]byte, error) {
	connection, err := net.DialTimeout(network, address, timeout)
	if err != nil {
		return nil, err
	}
	defer connection.Close()
	if err := connection.SetDeadline(time.Now().Add(timeout)); err != nil {
		return nil, err
	}
	if _, err := io.WriteString(connection, request); err != nil {
		return nil, err
	}
	buffer := make([]byte, 128)
	length, err := connection.Read(buffer)
	if err != nil {
		return nil, err
	}
	return append([]byte(nil), buffer[:length]...), nil
}

// serve returns a fixed payload and records the original local destination IP
// for every connection that actually passed the production firewall.
func (sink *rootfulM4CSink) serve() {
	for {
		connection, err := sink.listener.Accept()
		if err != nil {
			return
		}
		host, _, splitErr := net.SplitHostPort(connection.LocalAddr().String())
		if splitErr == nil {
			sink.mu.Lock()
			sink.accepted[host]++
			sink.mu.Unlock()
		}
		_ = connection.SetDeadline(time.Now().Add(2 * time.Second))
		_, _ = io.WriteString(connection, "MYDOCKER_M4C_EGRESS_OK\n")
		_ = connection.Close()
	}
}

// serveUDP returns a fixed datagram only for the exact acceptance request and
// records which independently bound destination received the permitted probe.
func (sink *rootfulM4CSink) serveUDP(address string, listener net.PacketConn) {
	buffer := make([]byte, 128)
	for {
		length, remote, err := listener.ReadFrom(buffer)
		if err != nil {
			return
		}
		if string(buffer[:length]) != "MYDOCKER_M4C_EGRESS_PROBE\n" {
			continue
		}
		sink.mu.Lock()
		sink.udpAccepted[address]++
		sink.mu.Unlock()
		_, _ = listener.WriteTo([]byte("MYDOCKER_M4C_EGRESS_UDP_OK\n"), remote)
	}
}

// Accepted returns the synchronized count for one destination without
// exposing the mutable counter map to scenario assertions.
func (sink *rootfulM4CSink) Accepted(address string) int {
	return sink.AcceptedProtocol("tcp", address)
}

// AcceptedProtocol returns the synchronized TCP or UDP receive count for one
// destination without exposing either mutable counter map.
func (sink *rootfulM4CSink) AcceptedProtocol(protocol, address string) int {
	if sink == nil {
		return 0
	}
	sink.mu.Lock()
	defer sink.mu.Unlock()
	if protocol == "udp" {
		return sink.udpAccepted[address]
	}
	return sink.accepted[address]
}

// acceptedSnapshot returns an independent synchronized counter copy for
// diagnostics without exposing mutable sink state.
func (sink *rootfulM4CSink) acceptedSnapshot() map[string]int {
	sink.mu.Lock()
	defer sink.mu.Unlock()
	result := make(map[string]int, len(sink.accepted)+len(sink.udpAccepted))
	for address, count := range sink.accepted {
		result["tcp@"+address] = count
	}
	for address, count := range sink.udpAccepted {
		result["udp@"+address] = count
	}
	return result
}

// resetAccepted establishes the zero baseline after pre-policy reachability
// has been independently proven for every sink destination.
func (sink *rootfulM4CSink) resetAccepted() {
	sink.mu.Lock()
	defer sink.mu.Unlock()
	sink.accepted = make(map[string]int)
	sink.udpAccepted = make(map[string]int)
}

// Close removes only the exact test-owned listener, link, and namespace and
// refuses to delete a same-name foreign link after an unexpected replacement.
func (sink *rootfulM4CSink) Close() error {
	if sink == nil {
		return nil
	}
	sink.mu.Lock()
	if sink.closed {
		sink.mu.Unlock()
		return nil
	}
	sink.closed = true
	sink.mu.Unlock()
	var result error
	if sink.listener != nil {
		result = errors.Join(result, sink.listener.Close())
	}
	for _, listener := range sink.udpListeners {
		result = errors.Join(result, listener.Close())
	}
	handle, err := netlink.NewHandle()
	if err != nil {
		result = errors.Join(result, err)
	} else {
		link, lookupErr := handle.LinkByName(rootfulM4CSinkHostName)
		switch {
		case lookupErr == nil && link.Attrs().Alias == "mydocker-m4c-test-sink-host" && link.Type() == "veth":
			result = errors.Join(result, handle.LinkDel(link))
		case lookupErr == nil:
			result = errors.Join(result, errors.New("test sink host link identity changed; refusing deletion"))
		case !rootfulM4CLinkNotFound(lookupErr):
			result = errors.Join(result, lookupErr)
		}
		handle.Delete()
	}
	if sink.namespace.IsOpen() {
		result = errors.Join(result, sink.namespace.Close())
	}
	return result
}

// buildRootfulM4CProbe builds and publishes one static, test-only workload
// after preflight. It reports in-namespace network facts, serves both published
// roles, probes exact egress destinations, and then waits for SIGTERM.
func buildRootfulM4CProbe(t *testing.T, environment rootfulTestEnvironment, runRoot string) string {
	t.Helper()
	hostPath := filepath.Join(environment.Rootfs, strings.TrimPrefix(rootfulM4CProbePath, "/"))
	if _, err := os.Lstat(hostPath); err == nil {
		t.Fatalf("refuse to replace pre-existing M4C probe %s", hostPath)
	} else if !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("inspect M4C probe destination: %v", err)
	}
	sourcePath := filepath.Join(runRoot, "m4c-probe.go")
	if err := os.WriteFile(sourcePath, []byte(rootfulM4CProbeSource), 0o600); err != nil {
		t.Fatalf("write fixed M4C probe source: %v", err)
	}
	compiledPath := filepath.Join(runRoot, "m4c-probe")
	buildContext, cancelBuild := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancelBuild()
	command := exec.CommandContext(buildContext, "go", "build", "-trimpath", "-ldflags=-buildid=", "-o", compiledPath, sourcePath)
	command.Env = make([]string, 0, len(os.Environ())+3)
	for _, entry := range os.Environ() {
		if strings.HasPrefix(entry, "CGO_ENABLED=") || strings.HasPrefix(entry, "GOTOOLCHAIN=") || strings.HasPrefix(entry, "GOCACHE=") {
			continue
		}
		command.Env = append(command.Env, entry)
	}
	command.Env = append(command.Env, "CGO_ENABLED=0", "GOTOOLCHAIN=local", "GOCACHE="+filepath.Join(runRoot, "go-cache"))
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("build fixed M4C probe: %v: %s", err, output)
	}
	if err := os.Chmod(compiledPath, 0o755); err != nil {
		t.Fatalf("set compiled M4C probe mode: %v", err)
	}
	if err := requireRootOwnedRegular(compiledPath, true); err != nil {
		t.Fatalf("validate compiled M4C probe: %v", err)
	}
	source, err := os.Open(compiledPath)
	if err != nil {
		t.Fatalf("open compiled M4C probe: %v", err)
	}
	defer source.Close()
	destination, err := os.OpenFile(hostPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o755)
	if err != nil {
		t.Fatalf("publish M4C probe exclusively: %v", err)
	}
	publishedInfo, statErr := destination.Stat()
	if statErr != nil {
		_ = destination.Close()
		_ = os.Remove(hostPath)
		t.Fatalf("inspect exclusive M4C probe destination: %v", statErr)
	}
	copyErr := error(nil)
	if _, err := io.Copy(destination, source); err != nil {
		copyErr = err
	}
	publishErr := errors.Join(copyErr, destination.Chmod(0o755), destination.Sync(), destination.Close())
	if publishErr != nil {
		current, inspectErr := os.Lstat(hostPath)
		if inspectErr == nil && os.SameFile(publishedInfo, current) {
			_ = os.Remove(hostPath)
		}
		t.Fatalf("publish complete M4C probe: %v", publishErr)
	}
	finalInfo, err := os.Lstat(hostPath)
	if err != nil {
		t.Fatalf("inspect published M4C probe: %v", err)
	}
	if err := requireRootOwnedRegular(hostPath, true); err != nil {
		t.Fatalf("validate published M4C probe: %v", err)
	}
	t.Cleanup(func() {
		current, err := os.Lstat(hostPath)
		if errors.Is(err, os.ErrNotExist) {
			return
		}
		if err != nil || !os.SameFile(finalInfo, current) {
			t.Errorf("M4C probe identity changed; refusing cleanup: %v", err)
			return
		}
		if err := os.Remove(hostPath); err != nil {
			t.Errorf("remove exact M4C probe: %v", err)
		}
	})
	return rootfulM4CProbePath
}

const rootfulM4CProbeSource = `package main

import (
	"bufio"
	"encoding/binary"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// endpoint is one named destination tested from inside the Sandbox network namespace.
type endpoint struct {
	name string
	protocol string
	address string
}

// main serves publication roles, verifies the actual peer IPv6 switch and
// address set, runs normal/raw probes, and remains alive for signal operations.
func main() {
	allowed := flag.String("allowed", "", "allowed endpoint")
	private := flag.String("private", "", "private endpoint")
	linkLocal := flag.String("link-local", "", "link-local endpoint")
	metadata := flag.String("metadata", "", "metadata endpoint")
	allowedUDP := flag.String("allowed-udp", "", "allowed UDP endpoint")
	privateUDP := flag.String("private-udp", "", "private UDP endpoint")
	linkLocalUDP := flag.String("link-local-udp", "", "link-local UDP endpoint")
	metadataUDP := flag.String("metadata-udp", "", "metadata UDP endpoint")
	flag.Parse()
	ready := make(chan error, 4)
	go serve("0.0.0.0:18080", "MYDOCKER_M4C_CONTROL", ready)
	go serve("0.0.0.0:18081", "MYDOCKER_M4C_PREVIEW", ready)
	go serveUDP("0.0.0.0:18082", "MYDOCKER_M4C_CONTROL_UDP", ready)
	go serveUDP("0.0.0.0:18083", "MYDOCKER_M4C_PREVIEW_UDP", ready)
	for index := 0; index < 4; index++ {
		if err := <-ready; err != nil {
			fmt.Fprintf(os.Stderr, "listener failure: %v\n", err)
			os.Exit(20)
		}
	}
	namespace, err := os.Readlink("/proc/self/ns/net")
	if err != nil {
		fmt.Fprintf(os.Stderr, "network namespace readlink: %v\n", err)
		os.Exit(21)
	}
	address, err := interfaceAddress("eth0")
	if err != nil {
		fmt.Fprintf(os.Stderr, "eth0 address: %v\n", err)
		os.Exit(22)
	}
	if err := verifyPeerIPv6Disabled(); err != nil {
		fmt.Fprintf(os.Stderr, "eth0 IPv6 policy: %v\n", err)
		os.Exit(27)
	}
	gateway, err := defaultGateway("/proc/net/route")
	if err != nil {
		fmt.Fprintf(os.Stderr, "default route: %v\n", err)
		os.Exit(23)
	}
	loopback, err := net.InterfaceByName("lo")
	if err != nil || loopback.Flags&net.FlagUp == 0 {
		fmt.Fprintf(os.Stderr, "loopback is not up: interface=%v error=%v\n", loopback, err)
		os.Exit(24)
	}
	resolv, err := os.ReadFile("/etc/resolv.conf")
	if err != nil {
		fmt.Fprintf(os.Stderr, "read managed resolv.conf: %v\n", err)
		os.Exit(25)
	}
	fmt.Printf("MYDOCKER_M4C_NETNS=%s\n", namespace)
	fmt.Printf("MYDOCKER_M4C_ADDRESS=%s\n", address)
	fmt.Println("MYDOCKER_M4C_PEER_IPV6_DISABLED=1")
	fmt.Printf("MYDOCKER_M4C_GATEWAY=%s\n", gateway)
	fmt.Println("MYDOCKER_M4C_LOOPBACK=up")
	fmt.Printf("MYDOCKER_M4C_DNS=%s\n", strings.ReplaceAll(strings.TrimSpace(string(resolv)), "\n", "|"))
	for _, candidate := range []endpoint{
		{"TCP_ALLOWED", "tcp4", *allowed}, {"TCP_PRIVATE", "tcp4", *private},
		{"TCP_LINK_LOCAL", "tcp4", *linkLocal}, {"TCP_METADATA", "tcp4", *metadata},
		{"UDP_ALLOWED", "udp4", *allowedUDP}, {"UDP_PRIVATE", "udp4", *privateUDP},
		{"UDP_LINK_LOCAL", "udp4", *linkLocalUDP}, {"UDP_METADATA", "udp4", *metadataUDP},
	} {
		result := "blocked"
		if probe(candidate.protocol, candidate.address) {
			result = "allowed"
		}
		fmt.Printf("MYDOCKER_M4C_EGRESS_%s=%s\n", candidate.name, result)
	}
	if err := sendSourceSpoofProbes(address, gateway, *allowedUDP, *privateUDP); err != nil {
		fmt.Fprintf(os.Stderr, "raw source-spoof probes: %v\n", err)
		os.Exit(26)
	}
	fmt.Println("MYDOCKER_M4C_RAW_SPOOF_SENT=2")
	fmt.Println("MYDOCKER_M4C_READY")
	for {
		time.Sleep(time.Hour)
	}
}

// sendSourceSpoofProbes emits two valid UDP Ethernet frames from the real
// Sandbox veth. Sink receive counts independently prove neither forged IP nor
// forged MAC can bypass the bridge guard; successful send is not proof of drop.
func sendSourceSpoofProbes(prefix, gateway, allowed, denied string) error {
	link, err := net.InterfaceByName("eth0")
	if err != nil {
		return err
	}
	arp, err := os.ReadFile("/proc/net/arp")
	if err != nil {
		return err
	}
	var gatewayMAC net.HardwareAddr
	for _, line := range strings.Split(string(arp), "\n") {
		fields := strings.Fields(line)
		if len(fields) >= 6 && fields[0] == gateway && fields[2] == "0x2" && fields[5] == "eth0" {
			gatewayMAC, err = net.ParseMAC(fields[3])
			if err != nil {
				return err
			}
		}
	}
	if len(gatewayMAC) != 6 {
		return fmt.Errorf("gateway ARP was not resolved by ordinary probes")
	}
	source, _, err := net.ParseCIDR(prefix)
	if err != nil || source.To4() == nil {
		return fmt.Errorf("invalid owned source prefix %q", prefix)
	}
	source = source.To4()
	protocol := binary.NativeEndian.Uint16([]byte{8, 0})
	fd, err := syscall.Socket(syscall.AF_PACKET, syscall.SOCK_RAW|syscall.SOCK_CLOEXEC, int(protocol))
	if err != nil {
		return err
	}
	defer syscall.Close(fd)
	for index, target := range []string{denied, allowed} {
		host, portText, err := net.SplitHostPort(target)
		if err != nil {
			return err
		}
		port, err := strconv.ParseUint(portText, 10, 16)
		if err != nil || net.ParseIP(host).To4() == nil {
			return fmt.Errorf("invalid spoof probe endpoint %q", target)
		}
		payload := []byte("MYDOCKER_M4C_EGRESS_PROBE\n")
		frame := make([]byte, 14+20+8+len(payload))
		copy(frame[:6], gatewayMAC)
		copy(frame[6:12], link.HardwareAddr)
		copy(frame[12:14], []byte{8, 0})
		ip := frame[14:34]
		ip[0], ip[8], ip[9] = 0x45, 64, 17
		binary.BigEndian.PutUint16(ip[2:4], uint16(20+8+len(payload)))
		copy(ip[12:16], source)
		copy(ip[16:20], net.ParseIP(host).To4())
		if index == 0 {
			ip[15] ^= 0x40 // distinct usable address in this dedicated /24
		} else {
			frame[11] ^= 1 // assigned IP with an unauthorized Ethernet source
		}
		var sum uint32
		for offset := 0; offset < len(ip); offset += 2 {
			sum += uint32(binary.BigEndian.Uint16(ip[offset:offset+2]))
		}
		for sum > 0xffff {
			sum = sum&0xffff + sum>>16
		}
		binary.BigEndian.PutUint16(ip[10:12], ^uint16(sum))
		udp := frame[34:]
		binary.BigEndian.PutUint16(udp[:2], uint16(49151+index))
		binary.BigEndian.PutUint16(udp[2:4], uint16(port))
		binary.BigEndian.PutUint16(udp[4:6], uint16(8+len(payload)))
		copy(udp[8:], payload) // IPv4 permits a zero UDP checksum.
		destination := &syscall.SockaddrLinklayer{Protocol: protocol, Ifindex: link.Index, Halen: 6}
		copy(destination.Addr[:], gatewayMAC)
		if err := syscall.Sendto(fd, frame, 0, destination); err != nil {
			return err
		}
	}
	return nil
}

// serve accepts repeated host-published connections and returns its exact role marker.
func serve(address, marker string, ready chan<- error) {
	listener, err := net.Listen("tcp4", address)
	ready <- err
	if err != nil {
		return
	}
	for {
		connection, err := listener.Accept()
		if err != nil {
			return
		}
		_ = connection.SetDeadline(time.Now().Add(2 * time.Second))
		_, _ = io.WriteString(connection, marker+"\n")
		_ = connection.Close()
	}
}

// serveUDP accepts repeated host-published datagrams and returns its exact transport marker.
func serveUDP(address, marker string, ready chan<- error) {
	listener, err := net.ListenPacket("udp4", address)
	ready <- err
	if err != nil {
		return
	}
	buffer := make([]byte, 128)
	for {
		length, remote, err := listener.ReadFrom(buffer)
		if err != nil {
			return
		}
		if string(buffer[:length]) != "MYDOCKER_M4C_PUBLISH_PROBE\n" {
			continue
		}
		_, _ = listener.WriteTo([]byte(marker+"\n"), remote)
	}
}

// interfaceAddress returns the only canonical IPv4 prefix assigned to the requested link.
func interfaceAddress(name string) (string, error) {
	link, err := net.InterfaceByName(name)
	if err != nil {
		return "", err
	}
	addresses, err := link.Addrs()
	if err != nil {
		return "", err
	}
	for _, value := range addresses {
		ip, _, err := net.ParseCIDR(value.String())
		if err == nil && ip.To4() != nil {
			return value.String(), nil
		}
	}
	return "", fmt.Errorf("no IPv4 address")
}

// verifyPeerIPv6Disabled requires the kernel eth0 switch itself and no peer
// IPv6 addresses; namespace-global and loopback IPv6 are deliberately untouched.
func verifyPeerIPv6Disabled() error {
	value, err := os.ReadFile("/proc/sys/net/ipv6/conf/eth0/disable_ipv6")
	if err != nil {
		return err
	}
	if string(value) != "1\n" {
		return fmt.Errorf("unexpected disable_ipv6 value %q", value)
	}
	peer, err := net.InterfaceByName("eth0")
	if err != nil {
		return err
	}
	addresses, err := peer.Addrs()
	if err != nil {
		return err
	}
	for _, address := range addresses {
		ip, _, err := net.ParseCIDR(address.String())
		if err != nil || ip.To4() == nil {
			return fmt.Errorf("unexpected peer address %q", address)
		}
	}
	return nil
}

// defaultGateway parses the kernel's little-endian IPv4 route projection for eth0.
func defaultGateway(path string) (string, error) {
	handle, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer handle.Close()
	scanner := bufio.NewScanner(handle)
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) < 3 || fields[0] != "eth0" || fields[1] != "00000000" {
			continue
		}
		value, err := strconv.ParseUint(fields[2], 16, 32)
		if err != nil {
			return "", err
		}
		return net.IPv4(byte(value), byte(value>>8), byte(value>>16), byte(value>>24)).String(), nil
	}
	if err := scanner.Err(); err != nil {
		return "", err
	}
	return "", fmt.Errorf("no eth0 default route")
}

// probe reports success only after receiving the transport-specific exact sink response.
func probe(protocol, address string) bool {
	connection, err := net.DialTimeout(protocol, address, 700*time.Millisecond)
	if err != nil {
		return false
	}
	defer connection.Close()
	_ = connection.SetDeadline(time.Now().Add(700 * time.Millisecond))
	if protocol == "udp4" {
		if _, err := io.WriteString(connection, "MYDOCKER_M4C_EGRESS_PROBE\n"); err != nil {
			return false
		}
		buffer := make([]byte, 128)
		length, err := connection.Read(buffer)
		return err == nil && string(buffer[:length]) == "MYDOCKER_M4C_EGRESS_UDP_OK\n"
	}
	payload, err := io.ReadAll(io.LimitReader(connection, 128))
	return err == nil && string(payload) == "MYDOCKER_M4C_EGRESS_OK\n"
}
`

func TestRootfulM4CProcSocketConflictParser(t *testing.T) {
	address := netip.MustParseAddr(rootfulM4CControlPublishAddress)
	targets := map[rootfulM4CPublishSocketKey]map[netip.Addr]struct{}{
		{protocol: "tcp", port: rootfulM4CControlHostPort}:    {address: {}},
		{protocol: "tcp", port: rootfulM4CPreviewHostPort}:    {address: {}},
		{protocol: "udp", port: rootfulM4CUDPControlHostPort}: {address: {}},
	}
	tests := []struct {
		name         string
		protocol     string
		ipv6         bool
		table        string
		wantConflict bool
		wantError    bool
	}{
		{name: "IPv4 wildcard TCP listener", protocol: "tcp", table: "sl local_address rem_address st\n0: 00000000:6DB0 00000000:0000 0A", wantConflict: true},
		{name: "exact IPv4 TCP listener", protocol: "tcp", table: "sl local_address rem_address st\n0: 014012C6:6DB1 00000000:0000 0A", wantConflict: true},
		{name: "established TCP connection", protocol: "tcp", table: "sl local_address rem_address st\n0: 014012C6:6DB0 024012C6:1234 01"},
		{name: "different IPv4 listener", protocol: "tcp", table: "sl local_address rem_address st\n0: 0200007F:6DB0 00000000:0000 0A"},
		{name: "IPv6 wildcard TCP listener", protocol: "tcp", ipv6: true, table: "sl local_address rem_address st\n0: 00000000000000000000000000000000:6DB0 00000000000000000000000000000000:0000 0A", wantConflict: true},
		{name: "exact IPv4 UDP bind", protocol: "udp", table: "sl local_address rem_address st\n0: 014012C6:6DB3 00000000:0000 07", wantConflict: true},
		{name: "malformed row", protocol: "tcp", table: "sl local_address rem_address st\n0:", wantError: true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			conflict, err := rootfulM4CProcSocketConflict(strings.NewReader(test.table), test.protocol, test.ipv6, targets)
			if (err != nil) != test.wantError {
				t.Fatalf("parser error = %v, wantError=%t", err, test.wantError)
			}
			if (conflict != "") != test.wantConflict {
				t.Fatalf("conflict = %q, wantConflict=%t", conflict, test.wantConflict)
			}
		})
	}
}

// newRootfulM4CDaemonHarness creates private state/runtime/socket authority and
// passes the operator catalog through the production --network-config loader.
func newRootfulM4CDaemonHarness(t *testing.T, environment rootfulTestEnvironment, topology rootfulM4CTopology, runRoot string) *rootfulDaemonHarness {
	return newRootfulM4CDaemonHarnessWithFactory(t, environment, topology, runRoot, "network-acceptance", rootfulM4CRuntimeName, nil)
}

// newRootfulM4CFaultDaemonHarness preserves the complete production runtime,
// daemon, UDS and public-client path while wrapping only the real HostOps
// firewall acquisition entry point.
func newRootfulM4CFaultDaemonHarness(t *testing.T, environment rootfulTestEnvironment, topology rootfulM4CTopology, runRoot string, calls *atomic.Int32) *rootfulDaemonHarness {
	t.Helper()
	openRuntime := func(ctx context.Context, config daemonConfig) (daemonRuntime, error) {
		factory := func(namespaceAccess networkpkg.NetworkNamespaceAccess, configs ...networkpkg.Config) (networkpkg.HostOps, error) {
			host, err := networkpkg.NewLinuxHostOps(namespaceAccess, configs...)
			if err != nil {
				return nil, err
			}
			return &rootfulM4CFirewallFaultHost{HostOps: host, calls: calls}, nil
		}
		return openProductionRuntimeWithNetworkHostFactory(ctx, config, factory)
	}
	return newRootfulM4CDaemonHarnessWithFactory(t, environment, topology, runRoot, "network-firewall-fault", rootfulM4CFaultRuntimeName, openRuntime)
}

// newRootfulM4CDaemonHarnessWithFactory creates the scenario's private state,
// socket, and runtime roots after preflight, preserving production arguments
// while allowing only the controlled firewall-fault scenario to wrap HostOps.
func newRootfulM4CDaemonHarnessWithFactory(t *testing.T, environment rootfulTestEnvironment, topology rootfulM4CTopology, runRoot, scenarioName, runtimeName string, openRuntime runtimeFactory) *rootfulDaemonHarness {
	t.Helper()
	scenarioRoot := filepath.Join(runRoot, scenarioName)
	stateRoot := filepath.Join(scenarioRoot, "state")
	socketRoot := filepath.Join(scenarioRoot, "socket")
	if err := os.Mkdir(scenarioRoot, 0o700); err != nil {
		t.Fatalf("create private M4C scenario root: %v", err)
	}
	for description, path := range map[string]string{"state": stateRoot, "socket": socketRoot} {
		if err := os.Mkdir(path, 0o700); err != nil {
			t.Fatalf("create private M4C %s root: %v", description, err)
		}
	}
	runtimeRoot := filepath.Join(environment.WorkRoot, runtimeName)
	if err := os.Mkdir(runtimeRoot, 0o700); err != nil {
		t.Fatalf("create private M4C runtime root: %v", err)
	}
	config := daemonConfig{
		statePath: filepath.Join(stateRoot, "state.json"), runtimeRoot: runtimeRoot,
		socketPath: filepath.Join(socketRoot, "api.sock"), cgroupRoot: environment.CgroupRoot,
		shimPath: environment.Shim, networkConfigPath: topology.ConfigPath,
		networkConfigs: []networkpkg.Config{topology.Config.Clone()},
		preparedRootFS: map[provider.OpaqueID]isolation.RootfsConfig{
			rootfulSourceID: {AllowedRoot: filepath.Dir(environment.Rootfs), Rootfs: environment.Rootfs},
		},
		shutdown: 10 * time.Second,
	}
	args := []string{
		"--state", config.statePath, "--runtime-root", config.runtimeRoot, "--socket", config.socketPath,
		"--cgroup-root", config.cgroupRoot, "--shim", config.shimPath,
		"--prepared-rootfs", string(rootfulSourceID) + "=" + environment.Rootfs,
		"--network-config", topology.ConfigPath, "--shutdown-timeout", config.shutdown.String(),
	}
	return &rootfulDaemonHarness{config: config, args: args, open: openRuntime, requestTimeout: rootfulM4CRequestTimeout}
}

// runRootfulM4CBridgeLifecycle proves the real bridge, namespace address and
// route, separate publication roles, closed egress policy, stable Sandbox
// identity across Attempts and daemon reopen, and endpoint revocation.
func runRootfulM4CBridgeLifecycle(t *testing.T, harness *rootfulDaemonHarness, topology rootfulM4CTopology, sink *rootfulM4CSink, probePath string, manager *cgroupv2.Manager) {
	t.Helper()
	const sandboxID = "sandbox-rootful-m4c-primary"
	firstOperations := rootfulScenarioOperations("m4c-primary-first")
	secondOperations := rootfulScenarioOperations("m4c-primary-second")
	intent := v1.NetworkIntent{
		Mode:        v1.NetworkModeBridge,
		Attachments: []string{string(topology.Config.NetworkID)},
		ControlPortMappings: []v1.PortMapping{
			{Protocol: "tcp", HostAddress: rootfulM4CControlPublishAddress, HostPort: rootfulM4CControlHostPort, ContainerPort: rootfulM4CControlContainerPort},
			{Protocol: "udp", HostAddress: rootfulM4CControlPublishAddress, HostPort: rootfulM4CUDPControlHostPort, ContainerPort: rootfulM4CUDPControlContainerPort},
		},
		PreviewPortMappings: []v1.PortMapping{
			{Protocol: "tcp", HostAddress: rootfulM4CPreviewPublishAddress, HostPort: rootfulM4CPreviewHostPort, ContainerPort: rootfulM4CPreviewContainerPort},
			{Protocol: "udp", HostAddress: rootfulM4CPreviewPublishAddress, HostPort: rootfulM4CUDPPreviewHostPort, ContainerPort: rootfulM4CUDPPreviewContainerPort},
		},
		EgressAllowlist: []v1.EgressEndpoint{
			{IPv4Address: rootfulM4CAllowedAddress, Protocol: "tcp", Port: rootfulM4CEgressPort},
			{IPv4Address: rootfulM4CAllowedAddress, Protocol: "udp", Port: rootfulM4CUDPEgressPort},
		},
	}
	created := createRootfulM4CSandbox(t, context.Background(), harness.Client(), firstOperations.createSandbox, sandboxID, intent)
	attachment := assertRootfulM4CSandboxStatus(t, created, intent)
	assertRootfulM4CHostTopology(t, topology.Config, attachment.Address)

	first := startRootfulM4CAttempt(t, harness.Client(), firstOperations, sandboxID,
		"container-rootful-m4c-primary-first", "attempt-rootful-m4c-primary-first", probePath, attachment, true)
	assertRootfulM4CPublishedEndpoint(t, rootfulM4CControlPublishAddress, rootfulM4CControlHostPort, "MYDOCKER_M4C_CONTROL")
	assertRootfulM4CPublishedEndpoint(t, rootfulM4CPreviewPublishAddress, rootfulM4CPreviewHostPort, "MYDOCKER_M4C_PREVIEW")
	assertRootfulM4CUDPPublishedEndpoint(t, rootfulM4CControlPublishAddress, rootfulM4CUDPControlHostPort, "MYDOCKER_M4C_CONTROL_UDP")
	assertRootfulM4CUDPPublishedEndpoint(t, rootfulM4CPreviewPublishAddress, rootfulM4CUDPPreviewHostPort, "MYDOCKER_M4C_PREVIEW_UDP")
	assertRootfulM4CSinkPublishedPolicy(t, sink, attachment.Address)
	stopRootfulM4CAttempt(t, harness.Client(), firstOperations, "container-rootful-m4c-primary-first")
	assertRootfulM4CEndpointRevoked(t, rootfulM4CControlPublishAddress, rootfulM4CControlHostPort)
	assertRootfulM4CEndpointRevoked(t, rootfulM4CPreviewPublishAddress, rootfulM4CPreviewHostPort)
	assertRootfulM4CUDPEndpointRevoked(t, rootfulM4CControlPublishAddress, rootfulM4CUDPControlHostPort)
	assertRootfulM4CUDPEndpointRevoked(t, rootfulM4CPreviewPublishAddress, rootfulM4CUDPPreviewHostPort)
	assertRootfulM4CSinkEndpointRevoked(t, sink)

	second := startRootfulM4CAttempt(t, harness.Client(), secondOperations, sandboxID,
		"container-rootful-m4c-primary-second", "attempt-rootful-m4c-primary-second", probePath, attachment, true)
	if second.Namespace != first.Namespace || second.Address != first.Address || second.Gateway != first.Gateway {
		t.Fatalf("Sandbox network identity changed across Attempts: first=%+v second=%+v", first, second)
	}
	for _, protocol := range []string{"tcp", "udp"} {
		if got := sink.AcceptedProtocol(protocol, rootfulM4CAllowedAddress); got != 2 {
			t.Fatalf("primary Attempts reached allowed %s sink %d times, want 2", protocol, got)
		}
	}

	stopContext, cancelStop := context.WithTimeout(context.Background(), 20*time.Second)
	if err := harness.Stop(stopContext); err != nil {
		cancelStop()
		t.Fatalf("stop daemon with running M4C Attempt: %v", err)
	}
	cancelStop()
	startContext, cancelStart := context.WithTimeout(context.Background(), 30*time.Second)
	if err := harness.Start(startContext); err != nil {
		cancelStart()
		t.Fatalf("reopen M4C daemon from the same FileStore: %v", err)
	}
	cancelStart()
	client := harness.Client()
	recoveredSandbox, err := client.GetSandbox(context.Background(), sandboxID)
	if err != nil {
		t.Fatalf("GetSandbox after M4C daemon reopen: %v", err)
	}
	recoveredAttachment := assertRootfulM4CSandboxStatus(t, recoveredSandbox.Sandbox, intent)
	if recoveredAttachment.Address != attachment.Address || recoveredAttachment.Gateway != attachment.Gateway {
		t.Fatalf("recovered network identity = %+v, want %+v", recoveredAttachment, attachment)
	}
	recoveredContainer, err := client.GetContainer(context.Background(), "container-rootful-m4c-primary-second")
	if err != nil || recoveredContainer.Container.Status.Phase != "running" {
		t.Fatalf("running Attempt after daemon reopen = %+v, error=%v", recoveredContainer.Container, err)
	}
	assertRootfulM4CHostTopology(t, topology.Config, attachment.Address)
	assertRootfulM4CPublishedEndpoint(t, rootfulM4CControlPublishAddress, rootfulM4CControlHostPort, "MYDOCKER_M4C_CONTROL")
	assertRootfulM4CPublishedEndpoint(t, rootfulM4CPreviewPublishAddress, rootfulM4CPreviewHostPort, "MYDOCKER_M4C_PREVIEW")
	assertRootfulM4CUDPPublishedEndpoint(t, rootfulM4CControlPublishAddress, rootfulM4CUDPControlHostPort, "MYDOCKER_M4C_CONTROL_UDP")
	assertRootfulM4CUDPPublishedEndpoint(t, rootfulM4CPreviewPublishAddress, rootfulM4CUDPPreviewHostPort, "MYDOCKER_M4C_PREVIEW_UDP")
	assertRootfulM4CSinkPublishedPolicy(t, sink, attachment.Address)
	stopRootfulM4CAttempt(t, client, secondOperations, "container-rootful-m4c-primary-second")
	stopAndDeleteRootfulM4CSandbox(t, context.Background(), client, firstOperations, sandboxID)
	assertRootfulM4CEndpointRevoked(t, rootfulM4CControlPublishAddress, rootfulM4CControlHostPort)
	assertRootfulM4CEndpointRevoked(t, rootfulM4CPreviewPublishAddress, rootfulM4CPreviewHostPort)
	assertRootfulM4CUDPEndpointRevoked(t, rootfulM4CControlPublishAddress, rootfulM4CUDPControlHostPort)
	assertRootfulM4CUDPEndpointRevoked(t, rootfulM4CPreviewPublishAddress, rootfulM4CUDPPreviewHostPort)
	assertRootfulM4CSinkEndpointRevoked(t, sink)
	assertNoRootfulM4COwnedHostObjects(t, topology.Config)
	assertRootfulCgroupsAbsent(t, manager, sandboxID, "attempt-rootful-m4c-primary-first")
	assertRootfulCgroupsAbsent(t, manager, sandboxID, "attempt-rootful-m4c-primary-second")
	assertRootfulOperationEvents(t, client, []string{
		firstOperations.createSandbox,
		firstOperations.createContainer, firstOperations.startContainer, firstOperations.killContainer, firstOperations.deleteContainer,
		secondOperations.createContainer, secondOperations.startContainer, secondOperations.killContainer, secondOperations.deleteContainer,
		firstOperations.stopSandbox, firstOperations.deleteSandbox,
	})
}

// createRootfulM4CSandbox creates one bridge-mode Sandbox through pkg/client
// within its caller's scenario context and returns the validated projection.
func createRootfulM4CSandbox(t *testing.T, ctx context.Context, client *clientapi.Client, operationID, sandboxID string, intent v1.NetworkIntent) v1.Sandbox {
	t.Helper()
	response, err := client.CreateSandbox(ctx, operationID, v1.CreateSandboxRequest{
		SandboxID: sandboxID,
		Spec: v1.SandboxSpec{
			Hostname: "rootful-m4c", DNS: []string{rootfulM4CDNS}, Network: intent,
			Resources: v1.Resources{Requests: v1.ResourceRequests{}, Limits: v1.ResourceLimits{}},
		},
	})
	if err != nil {
		t.Fatalf("CreateSandbox(%s): %v", sandboxID, err)
	}
	return response.Sandbox
}

// assertRootfulM4CSandboxStatus requires one ready public attachment whose
// identity and complete policy echo exactly match immutable requested intent.
func assertRootfulM4CSandboxStatus(t *testing.T, sandbox v1.Sandbox, intent v1.NetworkIntent) v1.NetworkAttachmentStatus {
	t.Helper()
	if sandbox.Status.Phase != "ready" || !sandbox.Status.Network.Ready || sandbox.Status.Network.Mode != v1.NetworkModeBridge || len(sandbox.Status.Network.Attachments) != 1 {
		t.Fatalf("bridge Sandbox public status = %+v", sandbox.Status)
	}
	attachment := sandbox.Status.Network.Attachments[0]
	if !attachment.Ready || attachment.NetworkID != intent.Attachments[0] || attachment.Address == "" || attachment.Gateway != rootfulM4CGateway ||
		!reflect.DeepEqual(attachment.ControlPortMappings, intent.ControlPortMappings) ||
		!reflect.DeepEqual(attachment.PreviewPortMappings, intent.PreviewPortMappings) ||
		!reflect.DeepEqual(attachment.EgressAllowlist, intent.EgressAllowlist) {
		t.Fatalf("bridge attachment projection = %+v, intent=%+v", attachment, intent)
	}
	address, err := netip.ParseAddr(attachment.Address)
	if err != nil || !netip.MustParsePrefix(rootfulM4CPrefix).Contains(address) || address.String() == rootfulM4CGateway {
		t.Fatalf("allocated address %q is outside the usable formal pool", attachment.Address)
	}
	return attachment
}

// startRootfulM4CAttempt verifies the workload's actual eth0 IPv6 switch,
// topology and normal/raw probe markers; host checks separately verify sinks.
func startRootfulM4CAttempt(
	t *testing.T,
	client *clientapi.Client,
	operations rootfulOperationSet,
	sandboxID, containerID, attemptID, probePath string,
	attachment v1.NetworkAttachmentStatus,
	expectAllowed bool,
) rootfulM4CWorkloadObservation {
	t.Helper()
	policy := v1.TerminationPolicy{Signal: "SIGTERM", GracePeriodNanoseconds: int64(time.Second), EscalationSignal: "SIGKILL"}
	argv := []string{
		probePath,
		"--allowed=" + net.JoinHostPort(rootfulM4CAllowedAddress, fmt.Sprint(rootfulM4CEgressPort)),
		"--private=" + net.JoinHostPort(rootfulM4CPrivateAddress, fmt.Sprint(rootfulM4CEgressPort)),
		"--link-local=" + net.JoinHostPort(rootfulM4CLinkLocalAddress, fmt.Sprint(rootfulM4CEgressPort)),
		"--metadata=" + net.JoinHostPort(rootfulM4CMetadataAddress, fmt.Sprint(rootfulM4CEgressPort)),
		"--allowed-udp=" + net.JoinHostPort(rootfulM4CAllowedAddress, fmt.Sprint(rootfulM4CUDPEgressPort)),
		"--private-udp=" + net.JoinHostPort(rootfulM4CPrivateAddress, fmt.Sprint(rootfulM4CUDPEgressPort)),
		"--link-local-udp=" + net.JoinHostPort(rootfulM4CLinkLocalAddress, fmt.Sprint(rootfulM4CUDPEgressPort)),
		"--metadata-udp=" + net.JoinHostPort(rootfulM4CMetadataAddress, fmt.Sprint(rootfulM4CUDPEgressPort)),
	}
	if _, err := client.CreateContainer(context.Background(), operations.createContainer, sandboxID, v1.CreateContainerRequest{
		ContainerID: containerID, AttemptID: attemptID, RootFS: string(rootfulSourceID),
		Process: v1.ProcessSpec{Argv: argv, WorkingDirectory: "/", Termination: policy},
	}); err != nil {
		t.Fatalf("CreateContainer(%s): %v", containerID, err)
	}
	started, err := client.StartContainer(context.Background(), operations.startContainer, containerID)
	if err != nil || started.Container.Status.Phase != "running" {
		t.Fatalf("StartContainer(%s) = %+v, error=%v", containerID, started.Container, err)
	}
	waitRootfulLogMarker(t, client, containerID, attemptID, "MYDOCKER_M4C_READY", 20*time.Second)
	logs := collectRootfulLogs(t, client, containerID, attemptID)
	observation := parseRootfulM4CWorkloadObservation(t, logs)
	wantAddress := attachment.Address + "/24"
	if observation.Address != wantAddress || observation.Gateway != attachment.Gateway {
		t.Fatalf("Attempt namespace address/route = %+v, want %s via %s", observation, wantAddress, attachment.Gateway)
	}
	if observation.Loopback != "up" || observation.DNS != "# generated by mydocker|nameserver "+rootfulM4CDNS {
		t.Fatalf("bridge composition loopback/DNS = %q/%q, want up and managed resolver", observation.Loopback, observation.DNS)
	}
	if observation.RawSpoofSent != "2" {
		t.Fatalf("raw source-spoof probes were not sent: %q", observation.RawSpoofSent)
	}
	if observation.PeerIPv6Disabled != "1" {
		t.Fatalf("owned peer IPv6 switch lacks disabled readback: %q", observation.PeerIPv6Disabled)
	}
	hostNamespace, err := os.Readlink("/proc/self/ns/net")
	if err != nil {
		t.Fatalf("read host network namespace identity: %v", err)
	}
	if observation.Namespace == "" || observation.Namespace == hostNamespace {
		t.Fatalf("Attempt network namespace %q is not distinct from host %q", observation.Namespace, hostNamespace)
	}
	wantAllowed := "blocked"
	if expectAllowed {
		wantAllowed = "allowed"
	}
	for _, protocol := range []string{"TCP", "UDP"} {
		for name, want := range map[string]string{"ALLOWED": wantAllowed, "PRIVATE": "blocked", "LINK_LOCAL": "blocked", "METADATA": "blocked"} {
			key := protocol + "_" + name
			if observation.Egress[key] != want {
				t.Fatalf("Attempt egress %s = %q, want %q; logs=%q", key, observation.Egress[key], want, logs)
			}
		}
	}
	return observation
}

// parseRootfulM4CWorkloadObservation extracts exact single-value topology,
// IPv6-switch, normal-policy and raw-probe markers, rejecting missing/duplicate data.
func parseRootfulM4CWorkloadObservation(t *testing.T, logs []byte) rootfulM4CWorkloadObservation {
	t.Helper()
	values := make(map[string][]string)
	scanner := bufio.NewScanner(strings.NewReader(string(logs)))
	for scanner.Scan() {
		line := scanner.Text()
		if !strings.HasPrefix(line, "MYDOCKER_M4C_") {
			continue
		}
		key, value, found := strings.Cut(line, "=")
		if found {
			values[key] = append(values[key], value)
		}
	}
	if err := scanner.Err(); err != nil {
		t.Fatalf("scan M4C workload logs: %v", err)
	}
	only := func(key string) string {
		t.Helper()
		if len(values[key]) != 1 {
			t.Fatalf("M4C log marker %s appears %d times: %q", key, len(values[key]), logs)
		}
		return values[key][0]
	}
	return rootfulM4CWorkloadObservation{
		Namespace:        only("MYDOCKER_M4C_NETNS"),
		Address:          only("MYDOCKER_M4C_ADDRESS"),
		Gateway:          only("MYDOCKER_M4C_GATEWAY"),
		Loopback:         only("MYDOCKER_M4C_LOOPBACK"),
		DNS:              only("MYDOCKER_M4C_DNS"),
		RawSpoofSent:     only("MYDOCKER_M4C_RAW_SPOOF_SENT"),
		PeerIPv6Disabled: only("MYDOCKER_M4C_PEER_IPV6_DISABLED"),
		Egress: map[string]string{
			"TCP_ALLOWED": only("MYDOCKER_M4C_EGRESS_TCP_ALLOWED"), "TCP_PRIVATE": only("MYDOCKER_M4C_EGRESS_TCP_PRIVATE"),
			"TCP_LINK_LOCAL": only("MYDOCKER_M4C_EGRESS_TCP_LINK_LOCAL"), "TCP_METADATA": only("MYDOCKER_M4C_EGRESS_TCP_METADATA"),
			"UDP_ALLOWED": only("MYDOCKER_M4C_EGRESS_UDP_ALLOWED"), "UDP_PRIVATE": only("MYDOCKER_M4C_EGRESS_UDP_PRIVATE"),
			"UDP_LINK_LOCAL": only("MYDOCKER_M4C_EGRESS_UDP_LINK_LOCAL"), "UDP_METADATA": only("MYDOCKER_M4C_EGRESS_UDP_METADATA"),
		},
	}
}

// stopRootfulM4CAttempt verifies SIGTERM attribution and then removes the
// exact Container/Attempt through its public lifecycle operations.
func stopRootfulM4CAttempt(t *testing.T, client *clientapi.Client, operations rootfulOperationSet, containerID string) {
	t.Helper()
	policy := v1.TerminationPolicy{Signal: "SIGTERM", GracePeriodNanoseconds: int64(time.Second), EscalationSignal: "SIGKILL"}
	terminal, err := client.KillContainer(context.Background(), operations.killContainer, containerID, policy)
	if err != nil {
		t.Fatalf("KillContainer(%s): %v", containerID, err)
	}
	if terminal.Container.Status.Outcome.Presence != "captured" || terminal.Container.Status.Outcome.Signal != "SIGTERM" || terminal.Container.Status.Outcome.ExitCode != nil {
		t.Fatalf("M4C Attempt terminal outcome = %+v, want captured SIGTERM", terminal.Container.Status.Outcome)
	}
	if _, err := client.DeleteContainer(context.Background(), operations.deleteContainer, containerID); err != nil {
		t.Fatalf("DeleteContainer(%s): %v", containerID, err)
	}
}

// stopAndDeleteRootfulM4CSandbox performs the dependency-ordered public
// teardown within its caller's scenario context and requires validated terminal
// responses for both calls; cancellation never turns incomplete cleanup into success.
func stopAndDeleteRootfulM4CSandbox(t *testing.T, ctx context.Context, client *clientapi.Client, operations rootfulOperationSet, sandboxID string) {
	t.Helper()
	if _, err := client.StopSandbox(ctx, operations.stopSandbox, sandboxID); err != nil {
		t.Fatalf("StopSandbox(%s): %v", sandboxID, err)
	}
	if _, err := client.DeleteSandbox(ctx, operations.deleteSandbox, sandboxID); err != nil {
		t.Fatalf("DeleteSandbox(%s): %v", sandboxID, err)
	}
}

// assertRootfulM4CHostTopology independently verifies the owned isolated veth
// and exactly one inet/bridge owner-table pair, without conflating family names.
func assertRootfulM4CHostTopology(t *testing.T, config networkpkg.Config, address string) {
	t.Helper()
	inventory, err := inspectRootfulM4CHostInventory(config)
	if err != nil {
		t.Fatalf("inspect live M4C host topology: %v", err)
	}
	if len(inventory.Links) != 1 || len(inventory.Tables) != 2 {
		t.Fatalf("live M4C host inventory = %+v, want one link and two family tables for %s", inventory, address)
	}
	families := make(map[string]bool)
	for _, family := range inventory.Tables {
		families[family] = true
	}
	if !families[fmt.Sprint(nftables.TableFamilyINet)] || !families[fmt.Sprint(nftables.TableFamilyBridge)] {
		t.Fatalf("live owner tables lack the inet/bridge pair: %+v", inventory.Tables)
	}
	var linkName string
	for name := range inventory.Links {
		linkName = name
	}
	handle, err := netlink.NewHandle()
	if err != nil {
		t.Fatalf("open host netlink verifier: %v", err)
	}
	defer handle.Delete()
	link, err := handle.LinkByName(linkName)
	if err != nil {
		t.Fatalf("inspect owned M4C veth: %v", err)
	}
	bridge, err := handle.LinkByName(config.BridgeName)
	if err != nil {
		t.Fatalf("inspect operator M4C bridge: %v", err)
	}
	protocol, err := handle.LinkGetProtinfo(link)
	if err != nil {
		t.Fatalf("inspect M4C bridge-port isolation: %v", err)
	}
	if link.Type() != "veth" || link.Attrs().MasterIndex != bridge.Attrs().Index || link.Attrs().Flags&net.FlagUp == 0 || !protocol.Isolated {
		t.Fatalf("owned M4C link is not an up isolated bridge port: %+v protocol=%+v", link.Attrs(), protocol)
	}
}

// assertRootfulM4CPublishedEndpoint dials one host-side role and requires the
// exact response produced by its distinct container listener.
func assertRootfulM4CPublishedEndpoint(t *testing.T, address string, port uint32, marker string) {
	t.Helper()
	connection, err := net.DialTimeout("tcp4", net.JoinHostPort(address, fmt.Sprint(port)), 2*time.Second)
	if err != nil {
		t.Fatalf("dial published M4C endpoint %d: %v", port, err)
	}
	defer connection.Close()
	_ = connection.SetDeadline(time.Now().Add(2 * time.Second))
	payload, err := io.ReadAll(io.LimitReader(connection, 128))
	if err != nil || string(payload) != marker+"\n" {
		t.Fatalf("published M4C endpoint %d response = %q, error=%v", port, payload, err)
	}
}

// assertRootfulM4CUDPPublishedEndpoint sends a real host-local datagram to one
// role and requires the exact response emitted by its UDP container listener.
func assertRootfulM4CUDPPublishedEndpoint(t *testing.T, address string, port uint32, marker string) {
	t.Helper()
	payload, err := dialRootfulM4CUDP("udp4", net.JoinHostPort(address, fmt.Sprint(port)), "MYDOCKER_M4C_PUBLISH_PROBE\n", 2*time.Second)
	if err != nil || string(payload) != marker+"\n" {
		t.Fatalf("published UDP M4C endpoint %d response = %q, error=%v", port, payload, err)
	}
}

// assertRootfulM4CEndpointRevoked requires a deleted Sandbox publication to
// reject connection establishment rather than retain stale DNAT authority.
func assertRootfulM4CEndpointRevoked(t *testing.T, address string, port uint32) {
	t.Helper()
	connection, err := net.DialTimeout("tcp4", net.JoinHostPort(address, fmt.Sprint(port)), 800*time.Millisecond)
	if err == nil {
		_ = connection.Close()
		t.Fatalf("deleted Sandbox endpoint %d still accepts connections", port)
	}
}

// assertRootfulM4CUDPEndpointRevoked requires a removed UDP publication to
// produce no workload response, whether the kernel reports refusal or timeout.
func assertRootfulM4CUDPEndpointRevoked(t *testing.T, address string, port uint32) {
	t.Helper()
	payload, err := dialRootfulM4CUDP("udp4", net.JoinHostPort(address, fmt.Sprint(port)), "MYDOCKER_M4C_PUBLISH_PROBE\n", 800*time.Millisecond)
	if err == nil {
		t.Fatalf("deleted Sandbox UDP endpoint %d still returned %q", port, payload)
	}
}

// assertRootfulM4CSinkPublishedPolicy proves preview is reachable from a
// non-host namespace while control's non-loopback alias and direct Sandbox
// listener addresses remain unreachable without publication authorization.
func assertRootfulM4CSinkPublishedPolicy(t *testing.T, sink *rootfulM4CSink, sandboxAddress string) {
	t.Helper()
	payload, err := sink.Dial(net.JoinHostPort(rootfulM4CPreviewPublishAddress, fmt.Sprint(rootfulM4CPreviewHostPort)))
	if err != nil || string(payload) != "MYDOCKER_M4C_PREVIEW\n" {
		t.Fatalf("external preview endpoint response = %q, error=%v", payload, err)
	}
	udpPayload, err := sink.DialUDP(net.JoinHostPort(rootfulM4CPreviewPublishAddress, fmt.Sprint(rootfulM4CUDPPreviewHostPort)), "MYDOCKER_M4C_PUBLISH_PROBE\n")
	if err != nil || string(udpPayload) != "MYDOCKER_M4C_PREVIEW_UDP\n" {
		t.Fatalf("external UDP preview endpoint response = %q, error=%v", udpPayload, err)
	}
	for description, address := range map[string]string{
		"control through non-loopback host address": net.JoinHostPort(rootfulM4CPreviewPublishAddress, fmt.Sprint(rootfulM4CControlHostPort)),
		"direct control listener":                   net.JoinHostPort(sandboxAddress, fmt.Sprint(rootfulM4CControlContainerPort)),
		"direct preview listener":                   net.JoinHostPort(sandboxAddress, fmt.Sprint(rootfulM4CPreviewContainerPort)),
	} {
		if payload, err := sink.Dial(address); err == nil {
			t.Fatalf("%s unexpectedly reachable with response %q", description, payload)
		}
	}
	for description, address := range map[string]string{
		"UDP control through non-loopback host address": net.JoinHostPort(rootfulM4CPreviewPublishAddress, fmt.Sprint(rootfulM4CUDPControlHostPort)),
		"direct UDP control listener":                   net.JoinHostPort(sandboxAddress, fmt.Sprint(rootfulM4CUDPControlContainerPort)),
		"direct UDP preview listener":                   net.JoinHostPort(sandboxAddress, fmt.Sprint(rootfulM4CUDPPreviewContainerPort)),
	} {
		if payload, err := sink.DialUDP(address, "MYDOCKER_M4C_PUBLISH_PROBE\n"); err == nil {
			t.Fatalf("%s unexpectedly reachable with response %q", description, payload)
		}
	}
}

// assertRootfulM4CSinkEndpointRevoked requires the previously reachable
// external preview endpoint to fail after exact Sandbox deletion.
func assertRootfulM4CSinkEndpointRevoked(t *testing.T, sink *rootfulM4CSink) {
	t.Helper()
	if payload, err := sink.Dial(net.JoinHostPort(rootfulM4CPreviewPublishAddress, fmt.Sprint(rootfulM4CPreviewHostPort))); err == nil {
		t.Fatalf("deleted Sandbox external preview endpoint still returned %q", payload)
	}
	if payload, err := sink.DialUDP(net.JoinHostPort(rootfulM4CPreviewPublishAddress, fmt.Sprint(rootfulM4CUDPPreviewHostPort)), "MYDOCKER_M4C_PUBLISH_PROBE\n"); err == nil {
		t.Fatalf("deleted Sandbox external UDP preview endpoint still returned %q", payload)
	}
}

// Dial creates one connection inside the disposable sink namespace, restores
// the calling thread, and returns a bounded response from that namespace-bound
// socket. Failed policy probes return their dial or read error.
func (sink *rootfulM4CSink) Dial(address string) ([]byte, error) {
	if sink == nil || !sink.namespace.IsOpen() {
		return nil, errors.New("M4C sink namespace is unavailable")
	}
	runtime.LockOSThread()
	original, err := netns.Get()
	if err != nil {
		runtime.UnlockOSThread()
		return nil, fmt.Errorf("open original namespace for sink dial: %w", err)
	}
	if err := netns.Set(sink.namespace); err != nil {
		_ = original.Close()
		runtime.UnlockOSThread()
		return nil, fmt.Errorf("enter sink namespace for dial: %w", err)
	}
	connection, dialErr := net.DialTimeout("tcp4", address, 800*time.Millisecond)
	restoreErr := netns.Set(original)
	_ = original.Close()
	runtime.UnlockOSThread()
	if dialErr != nil || restoreErr != nil {
		if connection != nil {
			_ = connection.Close()
		}
		return nil, errors.Join(dialErr, restoreErr)
	}
	defer connection.Close()
	_ = connection.SetDeadline(time.Now().Add(800 * time.Millisecond))
	payload, err := io.ReadAll(io.LimitReader(connection, 128))
	return payload, err
}

// DialUDP performs one bounded UDP request/response exchange from inside the
// disposable sink namespace and restores the caller's namespace on every path.
func (sink *rootfulM4CSink) DialUDP(address, request string) ([]byte, error) {
	if sink == nil || !sink.namespace.IsOpen() {
		return nil, errors.New("M4C sink namespace is unavailable")
	}
	runtime.LockOSThread()
	original, err := netns.Get()
	if err != nil {
		runtime.UnlockOSThread()
		return nil, fmt.Errorf("open original namespace for UDP sink dial: %w", err)
	}
	if err := netns.Set(sink.namespace); err != nil {
		_ = original.Close()
		runtime.UnlockOSThread()
		return nil, fmt.Errorf("enter sink namespace for UDP dial: %w", err)
	}
	payload, dialErr := dialRootfulM4CUDP("udp4", address, request, 800*time.Millisecond)
	restoreErr := netns.Set(original)
	_ = original.Close()
	runtime.UnlockOSThread()
	return payload, errors.Join(dialErr, restoreErr)
}

// runRootfulM4CDefaultDeny proves that an empty egress allowlist does not
// silently inherit the operator's available destinations.
func runRootfulM4CDefaultDeny(t *testing.T, harness *rootfulDaemonHarness, topology rootfulM4CTopology, sink *rootfulM4CSink, probePath string) {
	t.Helper()
	const sandboxID = "sandbox-rootful-m4c-default-deny"
	operations := rootfulScenarioOperations("m4c-default-deny")
	intent := v1.NetworkIntent{Mode: v1.NetworkModeBridge, Attachments: []string{string(topology.Config.NetworkID)}}
	created := createRootfulM4CSandbox(t, context.Background(), harness.Client(), operations.createSandbox, sandboxID, intent)
	attachment := assertRootfulM4CSandboxStatus(t, created, intent)
	tcpBefore := sink.AcceptedProtocol("tcp", rootfulM4CAllowedAddress)
	udpBefore := sink.AcceptedProtocol("udp", rootfulM4CAllowedAddress)
	startRootfulM4CAttempt(t, harness.Client(), operations, sandboxID,
		"container-rootful-m4c-default-deny", "attempt-rootful-m4c-default-deny", probePath, attachment, false)
	if got := sink.AcceptedProtocol("tcp", rootfulM4CAllowedAddress); got != tcpBefore {
		t.Fatalf("empty allowlist reached operator-available TCP sink: before=%d after=%d", tcpBefore, got)
	}
	if got := sink.AcceptedProtocol("udp", rootfulM4CAllowedAddress); got != udpBefore {
		t.Fatalf("empty allowlist reached operator-available UDP sink: before=%d after=%d", udpBefore, got)
	}
	stopRootfulM4CAttempt(t, harness.Client(), operations, "container-rootful-m4c-default-deny")
	stopAndDeleteRootfulM4CSandbox(t, context.Background(), harness.Client(), operations, sandboxID)
	assertNoRootfulM4COwnedHostObjects(t, topology.Config)
}

// runRootfulM4CConcurrency creates independent Sandboxes concurrently,
// requires unique addresses, and proves one shared host binding conflicts
// durably without disturbing its existing owner. One shared context bounds
// the full scenario's API work without turning elapsed time into a latency gate.
func runRootfulM4CConcurrency(t *testing.T, harness *rootfulDaemonHarness, topology rootfulM4CTopology) {
	t.Helper()
	scenarioContext, cancelScenario := context.WithTimeout(context.Background(), rootfulM4CConcurrencyTimeout)
	defer cancelScenario()
	const concurrentSandboxes = 8
	type createResult struct {
		index      int
		sandboxID  string
		operations rootfulOperationSet
		response   v1.SandboxResponse
		err        error
	}
	results := make(chan createResult, concurrentSandboxes)
	var group sync.WaitGroup
	for index := 0; index < concurrentSandboxes; index++ {
		index := index
		group.Add(1)
		go func() {
			defer group.Done()
			sandboxID := fmt.Sprintf("sandbox-rootful-m4c-concurrent-%02d", index)
			operations := rootfulScenarioOperations(fmt.Sprintf("m4c-concurrent-%02d", index))
			response, err := harness.Client().CreateSandbox(scenarioContext, operations.createSandbox, v1.CreateSandboxRequest{
				SandboxID: sandboxID,
				Spec: v1.SandboxSpec{
					Hostname: "rootful-m4c-concurrent", Network: v1.NetworkIntent{Mode: v1.NetworkModeBridge, Attachments: []string{string(topology.Config.NetworkID)}},
					Resources: v1.Resources{Requests: v1.ResourceRequests{}, Limits: v1.ResourceLimits{}},
				},
			})
			results <- createResult{index: index, sandboxID: sandboxID, operations: operations, response: response, err: err}
		}()
	}
	group.Wait()
	close(results)
	created := make([]createResult, 0, concurrentSandboxes)
	addresses := make(map[string]string, concurrentSandboxes)
	for result := range results {
		if result.err != nil {
			t.Errorf("concurrent CreateSandbox(%s): %v", result.sandboxID, result.err)
			continue
		}
		attachment := assertRootfulM4CSandboxStatus(t, result.response.Sandbox, result.response.Sandbox.Spec.Network)
		if owner, duplicate := addresses[attachment.Address]; duplicate {
			t.Errorf("concurrent Sandboxes %s and %s share address %s", owner, result.sandboxID, attachment.Address)
		}
		addresses[attachment.Address] = result.sandboxID
		created = append(created, result)
	}
	if len(created) != concurrentSandboxes {
		t.Fatalf("concurrent ready Sandboxes = %d, want %d", len(created), concurrentSandboxes)
	}
	sort.Slice(created, func(left, right int) bool { return created[left].index < created[right].index })
	for _, result := range created {
		stopAndDeleteRootfulM4CSandbox(t, scenarioContext, harness.Client(), result.operations, result.sandboxID)
	}
	assertNoRootfulM4COwnedHostObjects(t, topology.Config)

	holderID := "sandbox-rootful-m4c-port-holder"
	holderOperations := rootfulScenarioOperations("m4c-port-holder")
	portIntent := v1.NetworkIntent{
		Mode: v1.NetworkModeBridge, Attachments: []string{string(topology.Config.NetworkID)},
		ControlPortMappings: []v1.PortMapping{{
			Protocol: "tcp", HostAddress: rootfulM4CControlPublishAddress,
			HostPort: rootfulM4CConflictHostPort, ContainerPort: rootfulM4CControlContainerPort,
		}},
	}
	holder := createRootfulM4CSandbox(t, scenarioContext, harness.Client(), holderOperations.createSandbox, holderID, portIntent)
	assertRootfulM4CSandboxStatus(t, holder, portIntent)
	contenderID := "sandbox-rootful-m4c-port-contender"
	contenderOperations := rootfulScenarioOperations("m4c-port-contender")
	request := v1.CreateSandboxRequest{
		SandboxID: contenderID,
		Spec: v1.SandboxSpec{
			Hostname: "rootful-m4c-port-contender", Network: portIntent,
			Resources: v1.Resources{Requests: v1.ResourceRequests{}, Limits: v1.ResourceLimits{}},
		},
	}
	_, firstErr := harness.Client().CreateSandbox(scenarioContext, contenderOperations.createSandbox, request)
	if clientapi.CodeOf(firstErr) != v1.CodeConflict {
		t.Fatalf("conflicting host port CreateSandbox error = %v code=%q, want conflict", firstErr, clientapi.CodeOf(firstErr))
	}
	_, replayErr := harness.Client().CreateSandbox(scenarioContext, contenderOperations.createSandbox, request)
	if clientapi.CodeOf(replayErr) != v1.CodeConflict || replayErr.Error() != firstErr.Error() {
		t.Fatalf("conflicting CreateSandbox replay = %v, want exact %v", replayErr, firstErr)
	}
	if operationResponse, err := harness.Client().GetOperation(scenarioContext, contenderOperations.createSandbox); err != nil || operationResponse.Operation.State != "failed" || operationResponse.Operation.Result != "failed" {
		t.Fatalf("conflicting create operation = %+v, error=%v, want terminal failed", operationResponse.Operation, err)
	}
	if _, err := harness.Client().GetSandbox(scenarioContext, contenderID); clientapi.CodeOf(err) != v1.CodeNotFound {
		t.Fatalf("rolled-back port contender GetSandbox error = %v code=%q, want not_found", err, clientapi.CodeOf(err))
	}
	live, err := inspectRootfulM4CHostInventory(topology.Config)
	if err != nil || len(live.Links) != 1 || len(live.Tables) != 2 {
		t.Fatalf("port holder topology after contender conflict = %+v, error=%v", live, err)
	}
	stopAndDeleteRootfulM4CSandbox(t, scenarioContext, harness.Client(), holderOperations, holderID)
	assertNoRootfulM4COwnedHostObjects(t, topology.Config)
	if err := scenarioContext.Err(); err != nil {
		t.Fatalf("M4C concurrency correctness context expired: %v", err)
	}
}

// runRootfulM4CRollback injects a no-effect failure at the real HostOps
// firewall entry after the production daemon has checkpointed allocation,
// veth, bridge attachment and namespace address/route state. It then proves
// reverse rollback and exact terminal replay leave no owned residue.
func runRootfulM4CRollback(t *testing.T, harness *rootfulDaemonHarness, topology rootfulM4CTopology, firewallCalls *atomic.Int32) {
	t.Helper()
	const sandboxID = "sandbox-rootful-m4c-firewall-failure"
	operations := rootfulScenarioOperations("m4c-firewall-failure")
	intent := v1.NetworkIntent{
		Mode: v1.NetworkModeBridge, Attachments: []string{string(topology.Config.NetworkID)},
	}
	request := v1.CreateSandboxRequest{
		SandboxID: sandboxID,
		Spec: v1.SandboxSpec{
			Hostname: "rootful-m4c-firewall-failure", Network: intent,
			Resources: v1.Resources{Requests: v1.ResourceRequests{}, Limits: v1.ResourceLimits{}},
		},
	}
	_, firstErr := harness.Client().CreateSandbox(context.Background(), operations.createSandbox, request)
	if clientapi.CodeOf(firstErr) != v1.CodeInternal {
		t.Fatalf("injected firewall CreateSandbox error = %v code=%q, want internal rollback", firstErr, clientapi.CodeOf(firstErr))
	}
	if calls := firewallCalls.Load(); calls != 1 {
		t.Fatalf("injected firewall HostOps calls = %d, want exactly 1", calls)
	}
	assertNoRootfulM4COwnedHostObjects(t, topology.Config)
	_, replayErr := harness.Client().CreateSandbox(context.Background(), operations.createSandbox, request)
	if clientapi.CodeOf(replayErr) != v1.CodeInternal || replayErr.Error() != firstErr.Error() {
		t.Fatalf("late-failure exact replay = %v, want %v", replayErr, firstErr)
	}
	if calls := firewallCalls.Load(); calls != 1 {
		t.Fatalf("terminal replay reinvoked firewall HostOps: calls=%d, want 1", calls)
	}
	operationResponse, err := harness.Client().GetOperation(context.Background(), operations.createSandbox)
	if err != nil || operationResponse.Operation.State != "failed" || operationResponse.Operation.Result != "failed" {
		t.Fatalf("late-failure operation = %+v, error=%v, want terminal failed", operationResponse.Operation, err)
	}
	if _, err := harness.Client().GetSandbox(context.Background(), sandboxID); clientapi.CodeOf(err) != v1.CodeNotFound {
		t.Fatalf("late-failure Sandbox remains: error=%v code=%q", err, clientapi.CodeOf(err))
	}
	assertRootfulM4CFirewallRollbackEvents(t, harness.Client(), operations.createSandbox, sandboxID)
	assertNoRootfulM4COwnedHostObjects(t, topology.Config)
}

// assertRootfulM4CFirewallRollbackEvents proves the failed public operation
// crossed every preceding network checkpoint before rollback, never published
// a firewall receipt, and ended in one durable internal failure.
func assertRootfulM4CFirewallRollbackEvents(t *testing.T, client *clientapi.Client, operationID, sandboxID string) {
	t.Helper()
	wantOrdered := []string{
		string(operation.StageReserveIP), string(operation.StageCreateLink),
		string(operation.StageAttachBridge), string(operation.StageConfigureNetwork),
		string(operation.StageRollback), string(operation.StageComplete),
	}
	nextStage := 0
	matchingEvents := 0
	var after v1.ResumeToken
	for {
		page, err := client.Events(context.Background(), after, 500)
		if err != nil {
			t.Fatalf("Events(failed M4C create): %v", err)
		}
		for _, event := range page.Events {
			if event.OperationID != operationID {
				continue
			}
			matchingEvents++
			if event.Target.Kind != "sandbox" || event.Target.ID != sandboxID {
				t.Fatalf("failed M4C event target = %+v", event.Target)
			}
			if event.Stage == string(operation.StageConfigureFirewall) || event.Stage == string(operation.StageVerifyNetwork) {
				t.Fatalf("failed M4C create unexpectedly checkpointed stage %q", event.Stage)
			}
			if nextStage < len(wantOrdered) && event.Stage == wantOrdered[nextStage] {
				nextStage++
			}
			if event.Stage == string(operation.StageComplete) && (event.Result != "failed" || event.Reason != "internal") {
				t.Fatalf("failed M4C complete event = %+v", event)
			}
		}
		after = page.NextResumeToken
		if !page.HasMore {
			break
		}
	}
	if matchingEvents == 0 || nextStage != len(wantOrdered) {
		t.Fatalf("failed M4C event stage prefix matched %d/%d across %d events; want ordered %v", nextStage, len(wantOrdered), matchingEvents, wantOrdered)
	}
}

// runRootfulM4CForeignReplacement replaces a stopped Sandbox's owned veth
// with a same-name foreign dummy, proves delete refuses it, removes only the
// test-created dummy, and resumes the exact delete operation successfully.
func runRootfulM4CForeignReplacement(t *testing.T, harness *rootfulDaemonHarness, topology rootfulM4CTopology) {
	t.Helper()
	const sandboxID = "sandbox-rootful-m4c-foreign-replacement"
	operations := rootfulScenarioOperations("m4c-foreign-replacement")
	intent := v1.NetworkIntent{Mode: v1.NetworkModeBridge, Attachments: []string{string(topology.Config.NetworkID)}}
	created := createRootfulM4CSandbox(t, context.Background(), harness.Client(), operations.createSandbox, sandboxID, intent)
	assertRootfulM4CSandboxStatus(t, created, intent)
	if _, err := harness.Client().StopSandbox(context.Background(), operations.stopSandbox, sandboxID); err != nil {
		t.Fatalf("StopSandbox before foreign replacement: %v", err)
	}
	inventory, err := inspectRootfulM4CHostInventory(topology.Config)
	if err != nil || len(inventory.Links) != 1 {
		t.Fatalf("inspect owned link before foreign replacement = %+v, error=%v", inventory, err)
	}
	var linkName string
	for name := range inventory.Links {
		linkName = name
	}
	handle, err := netlink.NewHandle()
	if err != nil {
		t.Fatalf("open netlink handle for foreign replacement: %v", err)
	}
	defer handle.Delete()
	owned, err := handle.LinkByName(linkName)
	if err != nil {
		t.Fatalf("inspect exact owned link before replacement: %v", err)
	}
	if owned.Type() != "veth" || owned.Attrs().Alias != inventory.Links[linkName] {
		t.Fatalf("refuse to replace unexpected link identity: type=%s attrs=%+v", owned.Type(), owned.Attrs())
	}
	if err := handle.LinkDel(owned); err != nil {
		t.Fatalf("delete exact owned veth for controlled foreign-object test: %v", err)
	}
	const foreignAlias = "mydocker-m4c-test-foreign-replacement"
	foreign := &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: linkName}}
	if err := handle.LinkAdd(foreign); err != nil {
		t.Fatalf("create same-name foreign dummy: %v", err)
	}
	removeForeign := func() error {
		current, lookupErr := handle.LinkByName(linkName)
		if lookupErr != nil {
			return lookupErr
		}
		if current.Type() != "dummy" || current.Attrs().Alias != foreignAlias {
			return errors.New("same-name foreign dummy identity changed; refusing test cleanup")
		}
		return handle.LinkDel(current)
	}
	if err := handle.LinkSetAlias(foreign, foreignAlias); err != nil {
		_ = handle.LinkDel(foreign)
		t.Fatalf("mark same-name foreign dummy: %v", err)
	}
	_, deleteErr := harness.Client().DeleteSandbox(context.Background(), operations.deleteSandbox, sandboxID)
	current, lookupErr := handle.LinkByName(linkName)
	foreignRetained := lookupErr == nil && current.Type() == "dummy" && current.Attrs().Alias == foreignAlias
	if cleanupErr := removeForeign(); cleanupErr != nil {
		t.Fatalf("remove exact test-created foreign dummy: %v", cleanupErr)
	}
	if deleteErr == nil || !foreignRetained {
		t.Fatalf("DeleteSandbox foreign replacement error=%v retained=%t, want refusal without deletion", deleteErr, foreignRetained)
	}
	if _, err := harness.Client().DeleteSandbox(context.Background(), operations.deleteSandbox, sandboxID); err != nil {
		t.Fatalf("resume exact DeleteSandbox after foreign object removal: %v", err)
	}
	assertNoRootfulM4COwnedHostObjects(t, topology.Config)
}

// runRootfulM4CStress performs a deliberately finite number of complete
// bridge acquire/release cycles and requires a clean host after every cycle.
func runRootfulM4CStress(t *testing.T, harness *rootfulDaemonHarness, topology rootfulM4CTopology) {
	t.Helper()
	for index := 0; index < rootfulM4CStressIterations; index++ {
		sandboxID := fmt.Sprintf("sandbox-rootful-m4c-stress-%02d", index)
		operations := rootfulScenarioOperations(fmt.Sprintf("m4c-stress-%02d", index))
		intent := v1.NetworkIntent{Mode: v1.NetworkModeBridge, Attachments: []string{string(topology.Config.NetworkID)}}
		created := createRootfulM4CSandbox(t, context.Background(), harness.Client(), operations.createSandbox, sandboxID, intent)
		assertRootfulM4CSandboxStatus(t, created, intent)
		stopAndDeleteRootfulM4CSandbox(t, context.Background(), harness.Client(), operations, sandboxID)
		assertNoRootfulM4COwnedHostObjects(t, topology.Config)
	}
}

// cleanupRootfulM4CAcceptance makes a bounded public-API cleanup attempt after
// an assertion failure and never deletes links, tables, cgroups, or state by path.
func cleanupRootfulM4CAcceptance(harness *rootfulDaemonHarness, cleaned *bool) {
	if harness == nil {
		return
	}
	cleanupContext, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	if cleaned == nil || !*cleaned {
		if harness.Client() == nil {
			_ = harness.Start(cleanupContext)
		}
		if client := harness.Client(); client != nil {
			if listed, err := client.ListSandboxes(cleanupContext); err == nil {
				for sandboxIndex, sandbox := range listed.Sandboxes {
					if containers, listErr := client.ListContainers(cleanupContext, sandbox.ID); listErr == nil {
						for containerIndex, container := range containers.Containers {
							prefix := fmt.Sprintf("op-rootful-m4c-cleanup-%02d-%02d", sandboxIndex, containerIndex)
							if container.Status.Phase == "running" {
								_, _ = client.KillContainer(cleanupContext, prefix+"-kill", container.ID, v1.TerminationPolicy{
									Signal: "SIGTERM", GracePeriodNanoseconds: int64(time.Second), EscalationSignal: "SIGKILL",
								})
							}
							_, _ = client.DeleteContainer(cleanupContext, prefix+"-delete", container.ID)
						}
					}
					if current, getErr := client.GetSandbox(cleanupContext, sandbox.ID); getErr == nil && current.Sandbox.Status.Phase == "ready" {
						_, _ = client.StopSandbox(cleanupContext, fmt.Sprintf("op-rootful-m4c-cleanup-%02d-stop", sandboxIndex), sandbox.ID)
					}
					_, _ = client.DeleteSandbox(cleanupContext, fmt.Sprintf("op-rootful-m4c-cleanup-%02d-delete", sandboxIndex), sandbox.ID)
				}
			}
		}
	}
	_ = harness.Stop(cleanupContext)
}
