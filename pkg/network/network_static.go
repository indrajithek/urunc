// Copyright (c) 2023-2026, Nubificus LTD
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package network

import (
	"fmt"
	"os"
	"os/exec"
	"slices"
	"strings"

	"github.com/urunc-dev/urunc/internal/constants"
)

var StaticIPAddr = fmt.Sprintf("%s/30", constants.StaticNetworkTapIP)

// StaticNetwork gives the guest a private address behind NAT. The pod keeps
// its own address, so the containers of the pod that urunc hands over to runc,
// such as queue-proxy of Knative or wait of Argo Workflows, keep their network
// while the guest runs.
type StaticNetwork struct {
}

// iptablesRule is one rule of the static network: the table it goes in (nat,
// raw or filter) and the rest of its iptables arguments.
type iptablesRule struct {
	table string
	args  []string
}

// staticRules returns the iptables rules of the static network. eth is the
// interface of the pod, podIP its address, and tap the tap device of the guest.
//
//   - MASQUERADE: the connections of the guest leave with the pod IP.
//   - socket RETURN: a port that a container of the pod listens on stays in
//     the pod.
//   - DNAT for a TCP SYN: any other new TCP connection to the pod goes to the
//     guest. Connections that the pod already has stay in the pod.
//   - DNAT for the rest: UDP, ping and other protocols go to the guest.
//   - raw DROP: the guest can send only from its own address.
//   - raw DROP: the guest cannot reach 127.0.0.0/8 of the pod.
//   - filter DROP: the address of the guest is reachable only from inside the
//     pod.
//
// The rules are appended, after any rules that a service mesh added before.
func staticRules(eth, tap, podIP string) []iptablesRule {
	in := []string{"PREROUTING", "-i", eth, "-d", podIP}
	toGuest := []string{"-j", "DNAT", "--to-destination", constants.StaticNetworkUnikernelIP}
	return []iptablesRule{
		{"nat", []string{"POSTROUTING", "-s", StaticIPAddr, "-o", eth, "-j", "MASQUERADE"}},
		{"nat", slices.Concat(in, []string{"-m", "socket", "--nowildcard", "-j", "RETURN"})},
		{"nat", slices.Concat(in, []string{"-p", "tcp", "--syn"}, toGuest)},
		{"nat", slices.Concat(in, []string{"!", "-p", "tcp"}, toGuest)},
		{"raw", []string{"PREROUTING", "-i", tap, "!", "-s", constants.StaticNetworkUnikernelIP, "-j", "DROP"}},
		{"raw", []string{"PREROUTING", "-i", tap, "-d", "127.0.0.0/8", "-j", "DROP"}},
		{"filter", []string{"FORWARD", "-o", tap, "-m", "conntrack", "--ctstate", "NEW",
			"-m", "conntrack", "!", "--ctstate", "DNAT", "-j", "DROP"}},
	}
}

func addStaticRules(eth, tap, podIP string) error {
	iptables, err := exec.LookPath("iptables")
	if err != nil {
		return err
	}

	file, err := os.OpenFile("/proc/sys/net/ipv4/ip_forward", os.O_WRONLY, 0644)
	if err != nil {
		return fmt.Errorf("failed to open /proc/sys/net/ipv4/ip_forward: %w", err)
	}
	defer file.Close()
	if _, err = file.WriteString("1"); err != nil {
		return fmt.Errorf("failed to enable IP forwarding: %w", err)
	}

	var added []iptablesRule
	for _, rule := range staticRules(eth, tap, podIP) {
		check := slices.Concat([]string{"--wait", "1", "-t", rule.table, "-C"}, rule.args)
		if exec.Command(iptables, check...).Run() == nil {
			continue
		}
		add := slices.Concat([]string{"--wait", "1", "-t", rule.table, "-A"}, rule.args)
		if out, err := exec.Command(iptables, add...).CombinedOutput(); err != nil {
			for _, r := range added {
				del := slices.Concat([]string{"--wait", "1", "-t", r.table, "-D"}, r.args)
				_ = exec.Command(iptables, del...).Run()
			}
			return fmt.Errorf("iptables %s failed: %w: %s", strings.Join(add, " "), err, strings.TrimSpace(string(out)))
		}
		added = append(added, rule)
	}
	return nil
}

func (n StaticNetwork) NetworkSetup(uid uint32, gid uint32) (*UnikernelNetworkInfo, error) {
	newTapName := strings.ReplaceAll(DefaultTap, "X", "0")
	addTCRules := false
	redirectLink, err := discoverContainerIface()
	if err != nil {
		netlog.Errorf("failed to find container interface, (unikernel may have been spawned using ctr): %v", err)
		return nil, err
	}
	newTapDevice, err := networkSetup(newTapName, StaticIPAddr, redirectLink, addTCRules, uid, gid)
	if err != nil {
		return nil, err
	}
	ifInfo, err := getInterfaceInfo(redirectLink.Attrs().Name)
	if err != nil {
		return nil, err
	}
	err = addStaticRules(redirectLink.Attrs().Name, newTapDevice.Attrs().Name, ifInfo.IP)
	if err != nil {
		return nil, err
	}
	return &UnikernelNetworkInfo{
		TapDevice: newTapDevice.Attrs().Name,
		EthDevice: Interface{
			IP:             constants.StaticNetworkUnikernelIP,
			DefaultGateway: constants.StaticNetworkTapIP,
			Mask:           "255.255.255.252",
			Interface:      redirectLink.Attrs().Name, // or tap0_urunc?
			MAC:            redirectLink.Attrs().HardwareAddr.String(),
		},
	}, nil
}
