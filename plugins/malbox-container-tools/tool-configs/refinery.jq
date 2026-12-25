# Turns the script-deob JSON document (`script-deob <type> <sample> <out>`, see
# images/refinery/script-deob.py) into a malbox report.
# malbox-container-tools fills in `plugin` and `schema_version`.
#
# Verdict: obfuscation alone is common in legitimate web and admin scripts, so
#   - an executable (PE, ELF, Mach-O) decoded out of the script -> suspicious, score 60, confidence medium
#   - otherwise                                                 -> no verdict
# Indicators: URLs, domains, IPv4 addresses (private, loopback and link-local
# excluded) and email addresses found by Binary Refinery's xtp in every layer.

def text: if . == null then "" elif type == "string" then . else tojson end;
def internal: test("^(10\\.|127\\.|0\\.|169\\.254\\.|192\\.168\\.|172\\.(1[6-9]|2[0-9]|3[01])\\.)");
def plural($n; $one; $many): "\($n) \(if $n == 1 then $one else $many end)";
def highlight: {powershell: "powershell", javascript: "javascript", vbscript: "vbscript", batch: "batch", html: "html"}[.] // "text";
def lang_name: {powershell: "PowerShell", javascript: "JavaScript", vbscript: "VBScript", batch: "batch", html: "HTML/HTA/WSF", text: "text"}[.] // .;

.summary as $s
| [.layers[] | select(.parent != null and (.how | startswith("<script>") | not))] as $decoded
| [.layers[] | select(.kind == "script" and .preview != null and .preview != "" and (.id == 0 and .deobfuscated != true | not))] as $code
| {
  summary: (
    "\(.language | lang_name) script"
    + (if $s.deobfuscated then ", deobfuscated" else "" end)
    + (if ($decoded | length) > 0 then ", \(plural($decoded | length; "encoded layer"; "encoded layers")) decoded (depth \($s.max_depth))" else ", no encoded layers" end)
    + (if $s.payloads > 0 then ", \(plural($s.payloads; "payload"; "payloads"))" else "" end)
    + (if ($s.executables | length) > 0 then "; contains an executable (\($s.executables | join(", ")))" else "" end)
  ),
  verdict: (if ($s.executables | length) > 0 then {classification: "suspicious", score: 60, confidence: "medium"} else null end),
  ttps: (
    (if ($decoded | length) > 0 then [{id: "T1027", name: "Obfuscated Files or Information",
       evidence: "Binary Refinery: \(plural($decoded | length; "encoded layer"; "encoded layers")) (\($decoded | map(.how) | unique | join("; ")))"}] else [] end)
    + (if .language == "html" and ($s.executables | length) > 0 then [{id: "T1027.006", name: "HTML Smuggling",
       evidence: "Binary Refinery: executable decoded out of an HTML/HTA document"}] else [] end)
  ),
  indicators: (
    [ .indicators[]
      | ({url: "network.url", domain: "network.domain", ipv4: "network.ipv4", email: "network.email"}[.kind]) as $kind
      | select($kind != null)
      | select(.kind != "ipv4" or (.value | internal | not))
      | {kind: $kind, value: .value, context: "Binary Refinery: script layer \(.layer)"}
    ] | unique_by([.kind, .value])
  ),
  sections: [
    {
      id: "overview",
      title: "Script deobfuscation",
      blocks: (
        [ {
            type: "kv",
            pairs: [
              {key: "Language", value: (.language | lang_name)},
              {key: "Artifact type", value: .artifact_type, mono: true},
              {key: "Deobfuscated", value: (if $s.deobfuscated then "yes" else "no change" end)},
              {key: "Encoded layers", value: "\($decoded | length)"},
              {key: "Deepest layer", value: "\($s.max_depth)"},
              {key: "Payloads", value: "\($s.payloads)"},
              {key: "Files recovered", value: "\($s.artifacts)"},
              {key: "Binary Refinery", value: .version}
            ]
          } ]
        + (if ($s.executables | length) > 0 then [{type: "callout", level: "warn",
             text: "An executable (\($s.executables | join(", "))) is encoded inside the script; it was recovered for analysis."}] else [] end)
        + (if ($decoded | length) > 0 then [{type: "callout", level: "info",
             text: "\(plural($decoded | length; "encoded layer was"; "encoded layers were")) decoded (\($decoded | map(.how) | unique | join("; "))); recovered layers are analysed as artifacts of their own."}] else [] end)
        + [ .warnings[] | {type: "callout", level: "note", text: .} ]
      )
    },
    (if (.layers | length) > 1 then {
      id: "layers",
      title: "Script layers",
      blocks: [{
        type: "table",
        columns: [
          {key: "id", label: "Layer", type: "number"},
          {key: "parent", label: "Parent", type: "number"},
          {key: "depth", label: "Depth", type: "number"},
          {key: "content", label: "Content"},
          {key: "how", label: "Decoded from"},
          {key: "size", label: "Size", type: "number"},
          {key: "entropy", label: "Entropy", type: "number"},
          {key: "artifact", label: "Recovered as", type: "mono"},
          {key: "sha256", label: "SHA-256", type: "mono"}
        ],
        rows: [.layers[] | {id, parent, depth,
                            content: (if .kind == "script" then "\(.language | lang_name) script\(if .deobfuscated then " (deobfuscated)" else "" end)" else "\(.format) payload" end),
                            how, size, entropy, artifact, sha256}],
        sortable: true,
        searchable: true
      }]
    } else empty end),
    (if ($code | length) > 0 then {
      id: "code",
      title: "Deobfuscated script",
      blocks: (
        [ ($code | .[:12])[]
          | {type: "heading", level: 4, text: "Layer \(.id): \(.language | lang_name)\(if .deobfuscated then ", deobfuscated" else "" end)\(if .parent != null then " (\(.how))" else "" end)"},
            {type: "code", language: (.language | highlight), text: .preview},
            (if .preview_truncated then {type: "callout", level: "note", text: "Layer \(.id) is cut to its first 32 KiB here; the recovered file is complete."} else empty end)
        ]
        + (if ($code | length) > 12 then [{type: "callout", level: "note", text: "\($code | length) script layers; the first 12 are shown."}] else [] end)
      )
    } else empty end)
  ],
  raw: {version, language, artifact_type, summary, layers: (.layers | length), indicators: (.indicators | length)}
}
| if .verdict == null then del(.verdict) else . end
# The report topic of each section: what it is about.
| .sections |= map(.topic = {
    overview: "code",
    layers: "embedded",
    code: "code"
  }[.id])
