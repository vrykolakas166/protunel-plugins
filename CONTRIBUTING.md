# Adding a plugin

A plugin runs with the user's rights on their machine. Entries are reviewed
before they reach the index; expect questions about what your plugin does and
where its source is.

## 1. Make a key

```sh
minisign -G -E -p mykey.pub -s mykey.key
```

`-E` makes an Ed25519 key: minisign 2.x defaults to SLH-DSA, which the
registry does not accept yet (the public key must start with `RW`). Keep
`mykey.key` and its password safe. Every future version must be signed
by the same key: protunel pins it on first install and refuses an update
signed by another.

## 2. Build a package per platform

Lay out the plugin folder as protunel installs it, with `plugin.json` at the
top (see the protocol spec, section 9), then:

```sh
python3 scripts/registry.py pack build/linux-x86_64 openvpn-1.0.0-linux-x86_64.ptplugin --key mykey.key
```

This writes `SHA256SUMS`, signs it, and zips the folder. It prints the size
and SHA-256 for the entry. Upload the package somewhere stable over HTTPS;
never replace a published file, publish a new version instead.

## 3. Write the entry

Copy `docs/example-entry.json` to `plugins/<id>.json`.

| Field | Rule |
|---|---|
| `id` | Same as `plugin.json` `id`: lowercase letters, digits, single dashes |
| `name`, `description` | Shown in protunel's library (80 / 500 characters) |
| `publisher` | `{name, url?}` |
| `homepage` | https URL, ideally the source repository |
| `license` | SPDX identifier |
| `badge` | `verified` for third-party plugins; `official` is reserved |
| `publisherKey` | The key line of `mykey.pub` (starts with `RW`) |
| `versions[]` | Newest first; one object per release |
| `versions[].protocol` | `{min, max}`, equal to `plugin.json` |
| `versions[].minProtunel` | Oldest protunel version that works |
| `versions[].packages` | Per platform (`linux-x86_64`, `linux-aarch64`, `windows-x86_64`, `windows-aarch64`): `{url, sha256, size}` |
| `versions[].manifest` | The package's `plugin.json`, copied unchanged (the same for every platform). protunel shows the plugin from it before installing, and refuses a package whose `plugin.json` differs |

Check it locally:

```sh
python3 scripts/registry.py validate plugins/<id>.json
python3 scripts/registry.py verify plugins/<id>.json   # needs minisign
```

## 4. Open a pull request

One plugin per pull request. To release a new version later, add it to the
top of `versions` in another pull request. Old versions stay listed unless
they must be revoked.

## Revoking

A publisher or maintainer who finds a dangerous version opens a pull request
adding it to `revoked.json` with a reason. protunel stops and disables it on
its next index check.
