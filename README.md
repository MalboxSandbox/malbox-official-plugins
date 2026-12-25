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
| [`rustinel`](plugins/rustinel) | guest (Rust, Windows) | Records the detonation's ETW telemetry with Rustinel |
| [`hollows-hunter`](plugins/hollows-hunter) | guest (Rust, Windows) | Dumps unpacked and injected payloads of the sample's processes with HollowsHunter |
| [`cape-monitor`](plugins/cape-monitor) | guest (Rust, Windows) | Injects CAPEv2's capemon into the sample and collects its API logs, payloads and dropped files |
| [`behaviour-detector`](plugins/behaviour-detector) | host (Rust) | Runs SigmaHQ and Malbox sequence rules over `rustinel` and `cape-monitor` recordings |
| [`malbox-container-tools`](plugins/malbox-container-tools) | host (Rust) | Runs static analysis tools (capa, YARA, ClamAV, FLOSS, Speakeasy, de4dot and 13 more) in locked-down rootless Podman containers |

Install them with `malbox daemon plugin install <name>`, or from the web
marketplace.

## Layout

```
plugins/<name>/plugin.toml   one directory per plugin
crates/<name>/               Rust crates shared by several plugins
```

Each Rust plugin is its own Cargo package with a committed `Cargo.lock`; the
Malbox SDKs are git dependencies on `MalboxSandbox/malbox` (branch `dev`). The
Python plugin pins its requirements with hashes: edit `requirements.in`, then
regenerate `requirements.txt` with the command in its header.

The Windows collectors run third-party tools, pinned in each plugin's
`assets.lock` by URL and SHA-256. Building or packaging the plugin downloads
them into its `assets/` directory; nothing needs to be fetched by hand. Their
guest prerequisites are installed by the `rustinel-guest.yml` and
`cape-guest.yml` playbooks in `MalboxSandbox/malbox`. `cape-monitor` ships
CAPEv2's analyzer and capemon, which are GPL-3.0 licensed.

`malbox-container-tools` runs each tool from a local image: build them with
`plugins/malbox-container-tools/images/<tool>/build-image.sh`, and copy
`tool-configs/` to `<directory of malbox.toml>/tools/`. Each shipped tool has
a parameter of the same name, on by default; set it to `false` in a
submission's options, or with `--param malbox-container-tools.<tool>=false`,
to skip that tool.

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
