# Tailnet access policy for the embedded signing node

This is a ready-to-paste starting point for your tailnet access policy (the ACL / grants file). Every name below is a
placeholder. Edit the lines marked EDIT; leave the rest.

What the snippet does:

1. Gives the embedded signing node its own tag, so it is a separate identity from your devices and from the GUI machine.
2. Lets your household devices reach the signing hostname (HTTPS only) and nothing else on that node.
3. Keeps the GUI origin on its own machine identity: the GUI machine reaches the signing node's hostname like any other
   household device and gets no extra access to it.
4. Lets tagged signing nodes talk to each other on the node-to-node sync port, and nothing else, so peer sync and peer
   checkpoint exchange work without opening that port to household devices.

```jsonc
{
  // EDIT: the tag owner. Use your own admin identity or group, not a device.
  "tagOwners": {
    "tag:skein-signing": ["autogroup:admin"]
  },

  "acls": [
    // EDIT: the group that holds your household devices (placeholder name).
    // Household devices reach the signing node on the HTTPS port only.
    {
      "action": "accept",
      "src":    ["group:household"],
      "dst":    ["tag:skein-signing:443"]
    },

    // EDIT: node-to-node sync. Tagged signing nodes reach each other on the sync port only.
    // This is peer sync, checkpoint exchange and conversation sync between your own nodes.
    // Household devices are NOT in src here: they never need this port and must not have it.
    {
      "action": "accept",
      "src":    ["tag:skein-signing"],
      "dst":    ["tag:skein-signing:8443"]
    }
  ],

  // EDIT: the groups, one entry per household member (placeholder names).
  "groups": {
    "group:household": ["member-a@example.invalid", "member-b@example.invalid"]
  }
}
```

After you apply it, join the embedded node with an auth key that carries the `tag:skein-signing` tag, and run
`skein-node doctor -state <state dir> -signing-host <signing host name>` to check the setup (it only reads).

## What the plan fixes and what it leaves to you

- Fixed by the plan: the signing node is a separate tailnet identity, devices are identified by the tailnet peer
  identity only, the GUI never signs for a person, and the node-to-node sync port is reachable only between tagged
  signing nodes.
- Not fixed by the plan: the tag name, the group names, the ports and the member list. The names and the port numbers
  above are placeholders; choose your own. Where this document is silent, nothing is implied.

## Notes

- Use a tailnet name for the signing host (a dotted name), never an IP address: the doctor check refuses an IP literal.
- The sync port is a placeholder. If you change it, change both the `src` and the `dst` line together; a rule that
  opens the sync port to `group:household` is wrong and the doctor check flags it.
- Peer sync is authenticated at the application layer as well (node key pins, `nodelink.Pins`), so the tailnet rule is
  an access boundary, not the only authentication.
- Nothing in this file is secret. Do not paste auth keys, tokens or real addresses into it.
