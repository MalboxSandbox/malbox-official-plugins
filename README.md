# malbox-official-plugins

The plugins maintained by the Malbox team, listed in the
[official registry](https://github.com/MalboxSandbox/malbox-plugin-registry).

| Plugin | Type | What it does |
|--------|------|--------------|
| [`file-info`](plugins/file-info) | host (Rust) | Extracts basic file metadata, hashes, and magic type identification |
| [`yara-scanner`](plugins/yara-scanner) | guest (Rust) | Scans samples inside the guest VM using signature-based YARA rules |
| [`exec-checker`](plugins/exec-checker) | guest (Rust) | Checks that the sample runs in the guest |
| [`urlhaus`](plugins/urlhaus) | host (WASM) | Looks the domains, addresses and URLs other plugins found up on URLhaus |
| [`config-extractor`](plugins/config-extractor) | host (Python) | Extracts malware configurations with MACO, MWCP and CAPE parsers |

Install them with `malbox daemon plugin install <name>`, or from the web
marketplace.

## Layout

```
plugins/<name>/plugin.toml   one directory per plugin
```

Each Rust plugin is its own Cargo package with a committed `Cargo.lock`; the
Malbox SDKs are git dependencies on `MalboxSandbox/malbox` (branch `dev`). The
Python plugin pins its requirements with hashes: edit `requirements.in`, then
regenerate `requirements.txt` with the command in its header.

## Building locally

Inside the Malbox dev shell (`nix develop github:MalboxSandbox/malbox#backend`),
which has the WASM, musl and MinGW targets:

```bash
malbox daemon plugin package plugins/<name>             # writes dist/
malbox daemon plugin install ./plugins/<name>           # build and install here
```

Guest plugins build for both guest platforms (`linux-x64`, `windows-x64`).

## Releasing

Bump `version` in `plugins/<name>/plugin.toml`, merge, and push the tag
`<name>-v<version>`. The release workflow packages the plugin with the shared
Malbox release workflow, attests the build, publishes the release, and asks
the registry to list it (secret `REGISTRY_DISPATCH_TOKEN`: a token allowed to
run workflows of `MalboxSandbox/malbox-plugin-registry`).
