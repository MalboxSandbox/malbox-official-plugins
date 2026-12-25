# Turns the de4dot-run JSON document (`de4dot-run <sample> <out>`, see
# images/dotnet/de4dot-run.py) into a malbox report.
# malbox-container-tools fills in `plugin` and `schema_version`.
#
# No verdict: commercial software is obfuscated too. A known obfuscator is
# reported as information, and the cleaned assembly is analysed on its own.

# `output` is null when nothing was cleaned; jaq cannot index null.
(.output // {}) as $out
| {
  summary: (
    if .known_obfuscator | not then "No known .NET obfuscator"
    elif .deobfuscated then "Obfuscated with \(.detected); deobfuscated"
    else "Obfuscated with \(.detected); de4dot could not deobfuscate it" end
  ),
  sections: [
    {
      id: "overview",
      title: ".NET deobfuscation",
      blocks: (
        [ {
            type: "kv",
            pairs: ([
              {key: "Obfuscator", value: (if .known_obfuscator then .detected else "none detected" end)},
              {key: "Deobfuscated", value: (if .known_obfuscator | not then "" elif .deobfuscated then "yes" else "no" end)},
              {key: "Cleaned assembly", value: ($out.name // ""), mono: true},
              {key: "Cleaned size", value: (if $out.size != null then "\($out.size) bytes" else "" end)},
              {key: "Cleaned SHA-256", value: ($out.sha256 // ""), mono: true},
              {key: "String decryption", value: (if .known_obfuscator then "static only (the assembly's code never runs)" else "" end)},
              {key: "de4dotEx", value: (.version // "")}
            ] | map(select(.value != "")))
          } ]
        + (if .deobfuscated then [{type: "callout", level: "info",
             text: "The assembly is protected with \(.detected); the deobfuscated assembly was recovered for analysis."}]
           elif .known_obfuscator then [{type: "callout", level: "note",
             text: "de4dot detected \(.detected) but could not remove it\(if (.errors | length) > 0 then ": \(.errors | first)" else "" end)."}]
           else [] end)
      )
    },
    (if .known_obfuscator and (.log | length) > 0 then {
      id: "log",
      title: "de4dot log",
      collapsed: true,
      blocks: [{type: "code", language: "text", text: (.log | join("\n"))}]
    } else empty end)
  ],
  raw: {version, detected, known_obfuscator, deobfuscated, output}
}
# The report topic of each section: what it is about.
| .sections |= map(.topic = {
    overview: "packing",
    log: "diagnostics"
  }[.id])
