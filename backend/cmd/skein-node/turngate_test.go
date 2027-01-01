package main

import (
	"io"
	"os/user"
	"path/filepath"
	"testing"

	"skeinworks/shim/internal/node/gateway"
)

func TestG4GateFlags_DefaultsAndOverrides(t *testing.T) {
	o, err := parseServe([]string{"-state", "s", "-socket", "n.sock", "-signing-host", "h"}, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	if o.modelUser != "skein-model" || o.nodeGroup != "skein-gateway" {
		t.Fatalf("defaults: %q %q", o.modelUser, o.nodeGroup)
	}
	o, err = parseServe([]string{"-state", "s", "-socket", "n.sock", "-signing-host", "h", "-gateway-model-user", "m1", "-gateway-node-group", "g1"}, io.Discard)
	if err != nil || o.modelUser != "m1" || o.nodeGroup != "g1" {
		t.Fatalf("overrides: %+v %v", o, err)
	}
}

func TestG4GateFlags_SpecNamesTheNodeAccount(t *testing.T) {
	u, err := user.Current()
	if err != nil {
		t.Fatal(err)
	}
	spec, err := gateSpecFor(serveOpts{gatewaySocket: "/run/x/m.sock", modelUser: "m1", nodeGroup: "g1"})
	if err != nil {
		t.Fatal(err)
	}
	if spec != (gateway.Spec{SocketPath: "/run/x/m.sock", ModelUser: "m1", NodeUser: u.Username, NodeGroup: "g1"}) {
		t.Fatalf("spec: %+v", spec)
	}
	spec, _ = gateSpecFor(serveOpts{gatewaySocket: "/run/x/m.sock"})
	if spec.ModelUser != defaultModelUser || spec.NodeGroup != defaultNodeGroup {
		t.Fatalf("defaults: %+v", spec)
	}
}

// The production gate checks the real layout: a socket that is not there refuses the node with an error. It used
// to be built with no file-system view and panicked on the first check.
func TestG4GateFlags_ProductionGateRefusesWithoutPanicking(t *testing.T) {
	spec := gateway.Spec{SocketPath: filepath.Join(t.TempDir(), "absent.sock"), ModelUser: "m1", NodeUser: "n1", NodeGroup: "g1"}
	if g, err := openGatewayGate(spec); err == nil || g != nil {
		t.Fatalf("a missing model socket opened the gate: %v %v", g, err)
	}
	if _, err := buildTurnWiring(serveOpts{gatewaySocket: spec.SocketPath, poolTokens: 4}); err == nil {
		t.Fatal("a node with no model socket built its turn wiring")
	}
}
