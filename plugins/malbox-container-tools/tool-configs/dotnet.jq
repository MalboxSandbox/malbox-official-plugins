# Turns the dotnet-report JSON document (`dotnet-report <sample> <out>`, see
# images/dotnet/dotnet-report.py) into a malbox report.
# malbox-container-tools fills in `plugin` and `schema_version`.
#
# Verdict: what an assembly references is a weak signal on its own, so
#   - P/Invoke imports that write into or start code in another process
#                                            -> suspicious, score 60, confidence medium
#   - loads an assembly from bytes it decodes or reads from its resources
#                                            -> suspicious, score 50, confidence low
#   - otherwise                              -> no verdict
# Indicators: URLs in user strings, P/Invoke imports, the type library id
# (GuidAttribute, kept across builds of a project) and the module MVID.

def text: if . == null then "" elif type == "string" then . else tojson end;
def plural($n; $one; $many): "\($n) \(if $n == 1 then $one else $many end)";
def table($columns; $rows): {type: "table", columns: $columns, rows: $rows, sortable: true, searchable: true};

.signals as $s
| ($s.injection_imports | length > 0) as $injects
# The assembly and module rows are null in a module without them; jaq cannot index null.
| (.assembly // {}) as $asm
| (.module // {}) as $mod
| {
  summary: (
    ".NET assembly \($asm.name // .file_name)\(if $asm.version != null then " \($asm.version)" else "" end)"
    + (if .target_framework != null then " (\(.target_framework))" else "" end)
    + ": \(plural(.counts.types; "type"; "types")), \(plural(.counts.methods; "method"; "methods"))"
    + (if (.imports | length) > 0 then ", \(plural(.imports | length; "P/Invoke import"; "P/Invoke imports"))" else "" end)
    + (if (.resources | length) > 0 then ", \(plural(.resources | length; "resource"; "resources"))" else "" end)
    + (if .decompiled.ok then ", decompiled" else "" end)
  ),
  verdict: (
    if $injects then {classification: "suspicious", score: 60, confidence: "medium"}
    elif $s.reflective_loading then {classification: "suspicious", score: 50, confidence: "low"}
    else null end
  ),
  ttps: (
    (if $injects then [{id: "T1055", name: "Process Injection", evidence: "P/Invoke imports \($s.injection_imports | join(", "))"}] else [] end)
    + (if $s.reflective_loading then [{id: "T1620", name: "Reflective Code Loading",
         evidence: ([.notable_members[] | select(.category == "code loading" or .category == "decoding" or .category == "resources") | .member] | join(", "))}] else [] end)
  ),
  indicators: (
    [
      (.urls[] | {kind: "network.url", value: ., context: ".NET user string"}),
      (.imports[] | select(.function != null) | {kind: "file.pe.import", value: "\(.dll // "?")!\(.function)", context: ".NET P/Invoke"}),
      (.typelib_id | select(. != null) | {kind: "custom.dotnet.typelib_id", value: ., context: ".NET GuidAttribute (type library id)"}),
      ($mod.mvid | select(. != null) | {kind: "custom.dotnet.mvid", value: ., context: ".NET module version id"})
    ] | unique_by([.kind, .value])
  ),
  sections: [
    {
      id: "overview",
      title: ".NET assembly",
      blocks: (
        [ {
            type: "kv",
            pairs: ([
              {key: "Assembly", value: ($asm.name | text)},
              {key: "Version", value: ($asm.version | text)},
              {key: "Culture", value: ($asm.culture | text)},
              {key: "Public key token", value: ($asm.public_key_token | text), mono: true},
              {key: "Target framework", value: (.target_framework | text)},
              {key: "Metadata version", value: (.metadata_version | text)},
              {key: "CLR header version", value: .runtime_version},
              {key: "CLR flags", value: (.clr_flags | join(", "))},
              {key: "Entry point token", value: .entry_point_token, mono: true},
              {key: "Module", value: ($mod.name | text), mono: true},
              {key: "MVID", value: ($mod.mvid | text), mono: true},
              {key: "Type library id", value: (.typelib_id | text), mono: true},
              {key: "Title", value: (.attributes.AssemblyTitle | text)},
              {key: "Description", value: (.attributes.AssemblyDescription | text)},
              {key: "Company", value: (.attributes.AssemblyCompany | text)},
              {key: "Product", value: (.attributes.AssemblyProduct | text)},
              {key: "Copyright", value: (.attributes.AssemblyCopyright | text)},
              {key: "File version", value: (.attributes.AssemblyFileVersion | text)},
              {key: "Types", value: "\(.counts.types)"},
              {key: "Methods", value: "\(.counts.methods)"},
              {key: "Obfuscated-looking names", value: "\(.obfuscated_names.obfuscated) of \(.obfuscated_names.total)"},
              {key: "dnfile", value: .dnfile_version}
            ] | map(select(.value != "")))
          } ]
        + (if $injects then [{type: "callout", level: "warn",
             text: "The assembly imports functions that write into or start code in other processes: \($s.injection_imports | join(", "))."}] else [] end)
        + (if $s.reflective_loading then [{type: "callout", level: "warn",
             text: "The assembly loads assemblies from memory and decodes data or reads its resources: the pattern of .NET loaders."}] else [] end)
        + (if $s.obfuscated_names then [{type: "callout", level: "info",
             text: "\(.obfuscated_names.obfuscated) of \(.obfuscated_names.total) type and method names look obfuscated (non-ASCII, unprintable or one or two characters)."}] else [] end)
        + [ .warnings[] | {type: "callout", level: "note", text: .} ]
      )
    },
    (if (.references | length) > 0 or (.imports | length) > 0 then {
      id: "references",
      title: ".NET references and P/Invoke imports",
      blocks: (
        (if (.imports | length) > 0 then [table(
          [{key: "dll", label: "DLL", type: "mono"}, {key: "function", label: "Function", type: "mono"}, {key: "method", label: "Declared as", type: "mono"}];
          .imports
        )] else [] end)
        + (if (.references | length) > 0 then [table(
          [{key: "name", label: "Referenced assembly", type: "mono"}, {key: "version", label: "Version"}];
          .references
        )] else [] end)
      )
    } else empty end),
    (if (.notable_members | length) > 0 then {
      id: "members",
      title: "Framework members of interest",
      blocks: [table(
        [{key: "category", label: "Use"}, {key: "member", label: "Member", type: "mono"}];
        .notable_members
      )]
    } else empty end),
    (if (.resources | length) > 0 then {
      id: "resources",
      title: ".NET manifest resources",
      blocks: [table(
        [ {key: "name", label: "Resource", type: "mono"},
          {key: "visibility", label: "Visibility"},
          {key: "size", label: "Size", type: "number"},
          {key: "entries", label: "Entries", type: "number"},
          {key: "artifact", label: "Extracted as", type: "mono"},
          {key: "sha256", label: "SHA-256", type: "mono"} ];
        [.resources[] | {name, visibility: (if .public then "public" else "private" end), size,
                         entries: (.entries | length), artifact, sha256}]
      )]
    } else empty end),
    (if .decompiled.ok then {
      id: "decompiled",
      title: "Decompiled C# (ILSpy)",
      collapsed: true,
      blocks: (
        [{type: "code", language: "csharp", text: .decompiled.preview}]
        + (if .decompiled.preview_truncated then [{type: "callout", level: "note",
             text: "Only the first 64 KiB of \(.decompiled.size) bytes are shown; the full source was extracted as \(.decompiled.artifact)."}] else [] end)
      )
    } else empty end),
    (if (.user_strings | length) > 0 then {
      id: "user-strings",
      title: ".NET user strings",
      collapsed: true,
      blocks: [table([{key: "string", label: "String", type: "mono"}]; [.user_strings[] | {string: .}])]
    } else empty end),
    (if (.types | length) > 0 then {
      id: "types",
      title: ".NET types",
      collapsed: true,
      blocks: [table([{key: "namespace", label: "Namespace", type: "mono"}, {key: "name", label: "Type", type: "mono"}]; .types)]
    } else empty end)
  ],
  raw: {assembly, module, typelib_id, target_framework, counts, signals}
}
| if .verdict == null then del(.verdict) else . end
# The report topic of each section: what it is about.
| .sections |= map(.topic = {
    overview: "summary",
    references: "imports",
    members: "capabilities",
    resources: "embedded",
    decompiled: "code",
    "user-strings": "strings",
    types: "structure"
  }[.id])
