# protunel plugins

The plugin library for [protunel](https://github.com/vrykolakas166/protunel).
protunel lists, installs and updates VPN plugins (OpenVPN, later others) from
the signed index this repository publishes. Nothing here is executable code
for protunel itself: an entry points at a release package hosted by its
publisher, pinned by size and SHA-256.

The plugin protocol is specified in protunel's
[`docs/vpn-plugin-protocol.md`](https://github.com/vrykolakas166/protunel/blob/master/docs/vpn-plugin-protocol.md);
the distribution design is in
[`docs/vpn-plugins.md`](https://github.com/vrykolakas166/protunel/blob/master/docs/vpn-plugins.md).

## Layout

| Path | What |
|---|---|
| `plugins/<id>.json` | One entry per plugin: metadata, publisher key, versions, packages |
| `revoked.json` | Versions protunel must disable at once |
| `keys/registry.pub` | Public key of the index signature, compiled into protunel |
| `keys/official-publisher.pub` | Publisher key of the official plugins (badge `official`) |
| `scripts/registry.py` | Validate entries, verify packages, build the index, pack a plugin |
| `docs/example-entry.json` | A complete entry to copy |

## How a plugin gets in

1. The publisher builds a `.ptplugin` per platform with
   `scripts/registry.py pack`, signed with their own minisign key, and
   uploads it somewhere stable over HTTPS (a GitHub release asset is fine).
2. They open a pull request adding or updating `plugins/<id>.json`.
3. CI validates the entry, downloads every package of the changed entries,
   checks size, SHA-256, the publisher signature over `SHA256SUMS`, every
   file hash, and that `plugin.json` agrees with the entry.
4. A maintainer reviews the plugin and runs the conformance test
   (`protunel-plugin-test`, until CI can run it).
5. On merge, CI rebuilds `index.json`, signs it with the registry key and
   uploads both to the `index` release.

See [CONTRIBUTING.md](CONTRIBUTING.md) for the entry format.

## What protunel checks

- The index signature, against the key compiled into the app; that
  `generatedAt` is not older than the last index it accepted; and that the
  index is not past `expires` (45 days; `publish.yml` re-signs weekly, so an
  old copy served by a mirror cannot hide a revocation for long).
- After download, the package's `plugin.json` equals the version's
  `manifest` in the index: what the app showed before the install (name,
  kind, file types, form fields) is what it installs.
- Each download's size and SHA-256 against the index.
- The package's `SHA256SUMS.minisig` against the entry's `publisherKey`,
  pinned per plugin id on first install: an update signed by another key is
  refused.
- `revoked.json` entries: a revoked version is stopped and disabled.

## Index

Published at
`https://github.com/vrykolakas166/protunel-plugins/releases/download/index/index.json`
with `index.json.minisig` beside it.

```json
{
  "format": 1,
  "generatedAt": "2026-12-09T10:00:00Z",
  "expires": "2027-01-23T10:00:00Z",
  "plugins": [ "...entries as in plugins/*.json..." ],
  "revoked": [ { "id": "openvpn", "version": "1.0.1", "reason": "..." } ]
}
```

## Maintainers: keys

Two keys, both minisign with Ed25519 (`-E`). minisign 2.x makes SLH-DSA keys
by default, which minisign 0.x on CI and protunel cannot check yet.

- **Registry key** signs `index.json`. Generate it without a password (CI
  signs unattended), keep the secret key offline, and store it as the
  repository secret `REGISTRY_MINISIGN_KEY` (the full key file content):

  ```sh
  minisign -G -E -W -p keys/registry.pub -s registry.key
  ```

  Commit `keys/registry.pub`; protunel compiles in its key line. Rotating it
  needs a protunel release that knows the new key before the old one stops.

- **Official publisher key** signs the official plugin packages. Keep it with
  a password, off CI:

  ```sh
  minisign -G -E -p keys/official-publisher.pub -s official-publisher.key
  ```

The `publish` job runs in the `registry` environment: add required reviewers
there to gate every index publish.

Pull requests that change `scripts/` or `.github/` change what CI checks;
review them as code, not as entries.
