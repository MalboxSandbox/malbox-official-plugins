# Turns the speakeasy-run JSON document (`speakeasy-run <sample> <out>`, see
# images/speakeasy/speakeasy-run.py) into a malbox report.
# malbox-container-tools fills in `plugin` and `schema_version`.
#
# Verdict: emulation alone proves nothing (installers unpack, write files and
# set Run keys too), so the verdict stays weak:
#   - injection into another process, an autorun registry value or a service
#     created                              -> suspicious, score 50, confidence low
#   - otherwise                            -> no verdict
# Indicators: URLs from API arguments and decoded strings, DNS and HTTP host
# names, socket peers (private, loopback and link-local addresses excluded),
# user agents, created command lines, and the files and registry keys the
# sample created, wrote or deleted (opens and reads are left out: the runtime
# does many). Speakeasy answers DNS with fake addresses, which are not indicators.

def text: if . == null then "" elif type == "string" then . else tojson end;
def ipv4: test("^[0-9]{1,3}(\\.[0-9]{1,3}){3}$");
def internal: test("^(10\\.|127\\.|0\\.|169\\.254\\.|192\\.168\\.|172\\.(1[6-9]|2[0-9]|3[01])\\.)");
def plural($n; $one; $many): "\($n) \(if $n == 1 then $one else $many end)";
def table($columns; $rows): {type: "table", columns: $columns, rows: $rows, sortable: true, searchable: true};

.events as $ev
| .behaviours as $b
| ([.runs[] | select(.error != null)]) as $failed
| [$ev.files[] | select(.op == "create" or .op == "write" or .op == "delete" or .op == "directory_create" or .op == "directory_delete")] as $file_changes
| [$ev.registry[] | select(.op == "create_key" or .op == "write_value" or .op == "delete_key" or .op == "delete_value")] as $reg_changes
| ($b.injection or ($b.autoruns | length) > 0 or ($b.services | length) > 0) as $flagged
| {
  summary: (
    "Emulated \(.arch // "?") \(.file_type // "file"): \(plural(.runs | length; "run"; "runs")), \(plural(.totals.api // 0; "API call"; "API calls"))"
    + (if (.totals.network // 0) > 0 then ", \(plural(.totals.network; "network event"; "network events"))" else "" end)
    + (if ($file_changes | length) > 0 then ", \(plural($file_changes | length; "file change"; "file changes"))" else "" end)
    + (if ($reg_changes | length) > 0 then ", \(plural($reg_changes | length; "registry change"; "registry changes"))" else "" end)
    + (if (.recovered | length) > 0 then ", \(plural(.recovered | length; "file"; "files")) recovered" else "" end)
    + (if $b.injection then "; injects into another process" else "" end)
    + (if ($b.autoruns | length) > 0 then "; sets an autorun" else "" end)
    + (if ($b.services | length) > 0 then "; creates a service" else "" end)
  ),
  verdict: (if $flagged then {classification: "suspicious", score: 50, confidence: "low"} else null end),
  ttps: (
    (if $b.injection then [{id: "T1055", name: "Process Injection", evidence: "Speakeasy: code written into or started in \($b.injected_into | join(", "))"}] else [] end)
    + (if ($b.autoruns | length) > 0 then [{id: "T1547.001", name: "Registry Run Keys / Startup Folder", evidence: "Speakeasy: \($b.autoruns | join("; "))"}] else [] end)
    + (if ($b.services | length) > 0 then [{id: "T1543.003", name: "Windows Service", evidence: "Speakeasy: \($b.services | join("; "))"}] else [] end)
  ),
  indicators: (
    [
      (.urls[] | {kind: "network.url", value: .url, context: "Speakeasy: \(.source)"}),
      ($ev.network[] | select(.server != null and .server != "") | .server as $s
        | if ($s | ipv4) then (if ($s | internal) then empty else {kind: "network.ipv4", value: $s, context: "Speakeasy: \(.kind) to port \(.port | text)"} end)
          else {kind: "network.domain", value: $s, context: "Speakeasy: \(if .kind == "dns" then "DNS query" else "\(.kind) to port \(.port | text)" end)"} end),
      (.user_agents[] | {kind: "network.user_agent", value: ., context: "Speakeasy: HTTP client user agent"}),
      ($ev.processes[] | select(.op == "process_create" and .command_line != null and .command_line != "")
        | {kind: "host.command_line", value: .command_line, context: "Speakeasy: process created"}),
      ($file_changes[] | select(.path != null) | {kind: "host.file_path", value: .path, context: "Speakeasy: file \(.op)"}),
      ($reg_changes[] | select(.key != null) | {kind: "host.registry_key", value: .key, context: "Speakeasy: registry \(.op | gsub("_"; " "))"})
    ] | unique_by([.kind, .value])
  ),
  sections: [
    {
      id: "overview",
      title: "Windows emulation",
      blocks: (
        [ {
            type: "kv",
            pairs: ([
              {key: "Architecture", value: (.arch | text)},
              {key: "File type", value: (.file_type | text)},
              {key: "Image base", value: (.image_base | text), mono: true},
              {key: "Runs", value: "\(.runs | length)\(if ($failed | length) > 0 then " (\($failed | length) ended with an emulation error)" else "" end)"},
              {key: "Processes", value: "\(.processes | length)"},
              {key: "API calls", value: "\(.totals.api // 0) (\(.api_counts | length) distinct APIs)"},
              {key: "Emulation time", value: "\(.emulation_seconds) s"},
              {key: "Time limits", value: "\(.limits.per_run_seconds) s per run, \(.limits.total_seconds) s in total"},
              {key: "Speakeasy", value: "\(.version) (report \(.report_version | text))"}
            ] | map(select(.value != "")))
          } ]
        + (if $b.injection then [{type: "callout", level: "warn",
             text: "The sample writes code into or starts a thread in another process: \($b.injected_into | join(", "))."}] else [] end)
        + [ $b.autoruns[] | {type: "callout", level: "warn", text: "The sample sets an autorun registry value: \(.)."} ]
        + [ $b.services[] | {type: "callout", level: "warn", text: "The sample creates a Windows service: \(.)."} ]
        + (if .image_changes != null then [{type: "callout", level: "info",
             text: "The sample rewrote its own executable sections while it ran (\(.image_changes | to_entries | map("\(.key): \(.value) bytes") | join(", "))); the unpacked image was recovered for analysis."}] else [] end)
        + (if (.recovered | length) > 0 then [{type: "callout", level: "info",
             text: "\(plural(.recovered | length; "file was"; "files were")) recovered from the emulation and sent for analysis."}] else [] end)
        + (if ($failed | length) > 0 then [{type: "callout", level: "note",
             text: "\(plural($failed | length; "run"; "runs")) ended with an emulation error (\($failed | map(.error.type) | unique | join(", "))): Speakeasy models a subset of Windows, so behaviour after that point was not observed."}] else [] end)
        + [ .errors[] | {type: "callout", level: "note", text: "Speakeasy: \(.)"} ]
        + [ .warnings[] | {type: "callout", level: "note", text: .} ]
      )
    },
    (if (.recovered | length) > 0 then {
      id: "recovered",
      title: "Files recovered by emulation",
      blocks: [table(
        [ {key: "name", label: "File", type: "mono"},
          {key: "kind", label: "Kind"},
          {key: "source", label: "Source"},
          {key: "size", label: "Size", type: "number"},
          {key: "layout", label: "PE layout"},
          {key: "sha256", label: "SHA-256", type: "mono"} ];
        [.recovered[] | {name, kind: ({dropped: "dropped file", carved: "PE in memory", image: "unpacked sample image", code: "generated code"}[.kind] // .kind),
                         source, size, layout: (if .layout == null then null elif .truncated then "\(.layout) (truncated)" else .layout end), sha256}]
      )]
    } else empty end),
    (if (.urls | length) > 0 or ($ev.network | length) > 0 or (.user_agents | length) > 0 then {
      id: "network",
      title: "Network activity (emulated)",
      blocks: (
        (if ($ev.network | length) > 0 then [table(
          [ {key: "kind", label: "Kind"},
            {key: "server", label: "Server", type: "mono"},
            {key: "port", label: "Port", type: "number"},
            {key: "proto", label: "Protocol"},
            {key: "operation", label: "Operation"},
            {key: "headers", label: "Headers", type: "mono"} ];
          [$ev.network[] | {kind, server, port, proto, operation, headers}]
        )] else [] end)
        + (if (.urls | length) > 0 then [table(
          [ {key: "url", label: "URL", type: "mono"}, {key: "source", label: "Seen in"} ];
          .urls
        )] else [] end)
        + (if (.user_agents | length) > 0 then [{type: "kv", pairs: [.user_agents[] | {key: "User agent", value: ., mono: true}]}] else [] end)
      )
    } else empty end),
    (if ($ev.files | length) > 0 then {
      id: "files",
      title: "File activity (emulated)",
      blocks: [table(
        [ {key: "run", label: "Run", type: "number"},
          {key: "op", label: "Operation"},
          {key: "path", label: "Path", type: "mono"},
          {key: "size", label: "Bytes", type: "number"},
          {key: "flags", label: "Flags"},
          {key: "sha256", label: "Data SHA-256", type: "mono"} ];
        [$ev.files[] | {run, op: (.op | gsub("_"; " ")), path, size, flags, sha256}]
      )]
    } else empty end),
    (if ($ev.registry | length) > 0 then {
      id: "registry",
      title: "Registry activity (emulated)",
      blocks: [table(
        [ {key: "run", label: "Run", type: "number"},
          {key: "op", label: "Operation"},
          {key: "key", label: "Key", type: "mono"},
          {key: "value_name", label: "Value", type: "mono"},
          {key: "data", label: "Data", type: "mono"} ];
        [$ev.registry[] | {run, op: (.op | gsub("_"; " ")), key, value_name, data}]
      )]
    } else empty end),
    (if (.processes | length) > 1 or ($ev.processes | length) > 0 then {
      id: "processes",
      title: "Processes and threads (emulated)",
      blocks: (
        [table(
          [ {key: "pid", label: "PID", type: "mono"},
            {key: "parent_pid", label: "Parent PID", type: "mono"},
            {key: "path", label: "Image", type: "mono"},
            {key: "command_line", label: "Command line", type: "mono"} ];
          [.processes[] | {pid, parent_pid, path, command_line}]
        )]
        + (if ($ev.processes | length) > 0 then [table(
          [ {key: "run", label: "Run", type: "number"},
            {key: "op", label: "Event"},
            {key: "target", label: "Target", type: "mono"},
            {key: "target_pid", label: "Target PID", type: "mono"},
            {key: "address", label: "Address", type: "hex"} ];
          [$ev.processes[] | {run, op: (.op | gsub("_"; " ")), target: (.command_line // .path // .name),
                              target_pid, address: (.start_address // .base)}]
        )] else [] end)
      )
    } else empty end),
    (if ($ev.memory | length) > 0 then {
      id: "memory",
      title: "Executable and cross-process memory (emulated)",
      blocks: [table(
        [ {key: "run", label: "Run", type: "number"},
          {key: "op", label: "Operation"},
          {key: "base", label: "Address", type: "hex"},
          {key: "size", label: "Size", type: "number"},
          {key: "permissions", label: "Permissions", type: "mono"},
          {key: "target", label: "Process", type: "mono"},
          {key: "sha256", label: "Data SHA-256", type: "mono"} ];
        [$ev.memory[] | {run, op: (if .remote then "\(.op) (other process)" else .op end), base, size, permissions,
                         target: .path, sha256}]
      )]
    } else empty end),
    (if (.api_counts | length) > 0 then {
      id: "apis",
      title: "API calls (emulated)",
      collapsed: true,
      blocks: [
        table([{key: "api", label: "API", type: "mono"}, {key: "calls", label: "Calls", type: "number"}]; .api_counts),
        table(
          [ {key: "run", label: "Run", type: "number"},
            {key: "seq", label: "Seq", type: "number"},
            {key: "api", label: "API", type: "mono"},
            {key: "args", label: "Arguments", type: "mono"},
            {key: "return_value", label: "Returns", type: "mono"},
            {key: "calls", label: "Repeats", type: "number"} ];
          [.api_calls[] | {run, seq, api, args, return_value, calls}]
        )
      ]
    } else empty end),
    (if (.decoded_strings | length) > 0 then {
      id: "strings",
      title: "Strings decoded in memory",
      collapsed: true,
      blocks: (
        [table([{key: "string", label: "String", type: "mono"}, {key: "encoding", label: "Encoding"}]; .decoded_strings)]
        + (if .decoded_strings_total > (.decoded_strings | length) then [{type: "callout", level: "note",
             text: "\(.decoded_strings_total) strings; only the first \(.decoded_strings | length) are listed."}] else [] end)
      )
    } else empty end),
    {
      id: "runs",
      title: "Emulation runs",
      collapsed: true,
      blocks: (
        [table(
          [ {key: "index", label: "Run", type: "number"},
            {key: "type", label: "Entry"},
            {key: "name", label: "Name", type: "mono"},
            {key: "start_address", label: "Start", type: "hex"},
            {key: "pid", label: "PID", type: "mono"},
            {key: "api_calls", label: "API calls", type: "number"},
            {key: "return_value", label: "Returns", type: "mono"},
            {key: "error", label: "Ended with"} ];
          [.runs[] | {index, type: (.type | text | gsub("_"; " ")), name, start_address, pid, api_calls, return_value,
                      error: (if .error == null then null
                              else "\(.error.type)\(if .error.api != null then " in \(.error.api)" else "" end)\(if .error.message != null then ": \(.error.message)" else "" end)" end)}]
        )]
        + (if ($ev.exceptions | length) > 0 then [table(
          [ {key: "run", label: "Run", type: "number"},
            {key: "code", label: "Exception", type: "hex"},
            {key: "instruction", label: "Instruction", type: "mono"},
            {key: "module", label: "Module", type: "mono"},
            {key: "handler", label: "Handler", type: "hex"} ];
          [$ev.exceptions[] | {run, code, instruction, module, handler}]
        )] else [] end)
      )
    }
  ],
  raw: {
    version, report_version, arch, file_type, emulation_seconds, totals,
    runs: (.runs | length), recovered: (.recovered | length), behaviours
  }
}
| if .verdict == null then del(.verdict) else . end
# The report topic of each section: what it is about.
| .sections |= map(.topic = {
    overview: "behavior",
    recovered: "embedded",
    network: "network",
    files: "filesystem",
    registry: "registry",
    processes: "processes",
    memory: "memory",
    apis: "behavior",
    strings: "strings",
    runs: "diagnostics"
  }[.id])
