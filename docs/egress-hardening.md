# Egress hardening

## Why this matters

A model file is only numbers. It cannot reach out on its own. But a tool, a plugin, a script or a dependency running under the model or agent account can open its own connection and send household data out, or fetch new instructions from somewhere you did not choose.

The app-level policy only controls traffic that goes through the product. It cannot see a process that decides to make its own connection. Only an OS firewall rule stops a process going around it.

The firewall blocks direct egress from the model-runner user or cgroup. That user can still reach the HandySwarm egress proxy on loopback. Lookups the user asked for go through the proxy under per-task grants. Nothing else gets out.

You run the commands below. The product never runs sudo and never changes a firewall from code. Replace the placeholders `<model-user>`, `<model-cgroup>`, `<proxy-port>` and `<program-path>` with your own values before you run anything.

## Linux

nftables, made persistent. This blocks output from the model-runner uid or cgroup, allows loopback to the proxy port, and drops the rest:

```bash
nft add table inet skein_egress
nft add chain inet skein_egress output { type filter hook output priority 0 \; }
nft add rule inet skein_egress output meta skuid <model-user> oifname "lo" tcp dport <proxy-port> accept
nft add rule inet skein_egress output meta skuid <model-user> drop
nft add rule inet skein_egress output meta cgroup <model-cgroup> oifname "lo" tcp dport <proxy-port> accept
nft add rule inet skein_egress output meta cgroup <model-cgroup> drop
```

To make it persistent, save the ruleset and load it at boot, for example with your distribution's nftables service.

iptables equivalent:

```bash
iptables -A OUTPUT -m owner --uid-owner <model-user> -o lo -p tcp --dport <proxy-port> -j ACCEPT
iptables -A OUTPUT -m owner --uid-owner <model-user> -j DROP
iptables -A OUTPUT -m cgroup --cgroup <model-cgroup> -o lo -p tcp --dport <proxy-port> -j ACCEPT
iptables -A OUTPUT -m cgroup --cgroup <model-cgroup> -j DROP
```

Persist with your distribution's iptables-save tooling.

## Windows

Windows Defender Firewall outbound block rules per program, plus an allow rule to the loopback proxy port:

```powershell
New-NetFirewallRule -DisplayName "Skein block model-runner egress" -Direction Outbound -Program "<program-path>" -Action Block
New-NetFirewallRule -DisplayName "Skein allow loopback proxy" -Direction Outbound -RemoteAddress 127.0.0.1 -Protocol TCP -RemotePort <proxy-port> -Action Allow
```

Per-program rules follow the executable path. They must be rechecked after an update or a rename, because the path in the rule no longer matches the program that runs.

## macOS

A pf anchor scoped to the model-runner user:

```sh
echo "block out all to any user <model-user>" | sudo pfctl -a skein/egress -f -
echo "pass out route lo to any user <model-user> port <proxy-port>" | sudo pfctl -a skein/egress -f -
```

Honest limits. macOS pf is not presented as a supported per-app firewall. Rules can be reset by OS upgrades. User matching covers only sockets owned by that user. The live check confirms it is in place.

## Live check

The node tries a direct outbound connection as the model-runner user and requires it to be blocked, then a request through the proxy and requires it to succeed. If the node cannot run as the model-runner user without privilege, it prints the command text for the admin to run as that user. A failed or unrun check leaves the state NotInPlace.
