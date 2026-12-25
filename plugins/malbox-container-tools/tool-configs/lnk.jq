# Turns the lnk-report JSON document (`lnk-report <sample> <out>`, see
# images/lnk/lnk-report.py) into a malbox report.
# malbox-container-tools fills in `plugin` and `schema_version`.
#
# Verdict: shortcuts are a common first stage because they run any program with
# any arguments behind a document icon.
#   - a code-running system binary (LOLBin) with arguments, or an executable
#     appended after the shortcut               -> suspicious, score 60, confidence medium
#   - otherwise                                 -> no verdict
# Indicators: the command line, the target path, URLs in the arguments, and
# where the shortcut was made: the link tracker's machine name, the MAC
# addresses in its object ids and the volume serial number.

def text: if . == null then "" elif type == "string" then . else tojson end;
def table($columns; $rows): {type: "table", columns: $columns, rows: $rows, sortable: true, searchable: true};

.signals as $s
| ($s.lolbin or $s.appended_executable) as $flagged
| {
  summary: (
    (if .target != null then "Shortcut to \(.target)" else "Shortcut without a resolvable target" end)
    + (if .arguments != "" then " with \(.arguments | length) characters of arguments" else "" end)
    + (if .appended != null then "; \(.appended.size) bytes appended (\(.appended.format))" else "" end)
  ),
  verdict: (if $flagged then {classification: "suspicious", score: 60, confidence: "medium"} else null end),
  ttps: (if $s.technique != null then [{id: $s.technique.id, name: $s.technique.name,
          evidence: "Shortcut runs \(.target) with arguments"}] else [] end),
  indicators: (
    [
      (.command_line | select(. != null) | {kind: "host.command_line", value: ., context: "Shortcut command line"}),
      (.target | select(. != null) | {kind: "host.file_path", value: ., context: "Shortcut target"}),
      (.urls[] | {kind: "network.url", value: ., context: "Shortcut arguments"}),
      (.machine_id | select(. != null) | {kind: "custom.lnk.machine_id", value: ., context: "Machine that made the shortcut (link tracker)"}),
      (.mac_addresses[] | {kind: "custom.lnk.mac_address", value: ., context: "MAC address in the link tracker's object id"}),
      (.volume.serial | select(. != null and . != "") | {kind: "custom.lnk.volume_serial", value: (. | text), context: "Serial number of the target's volume"})
    ] | unique_by([.kind, .value])
  ),
  sections: [
    {
      id: "overview",
      title: "Windows shortcut",
      blocks: (
        [ {
            type: "kv",
            pairs: ([
              {key: "Target", value: (.target | text), mono: true},
              {key: "Target read from", value: (.target_source | text)},
              {key: "Arguments", value: .arguments, mono: true},
              {key: "Working directory", value: (.working_directory | text), mono: true},
              {key: "Relative path", value: (.relative_path | text), mono: true},
              {key: "Description", value: (.description | text)},
              {key: "Icon", value: (if .icon_location != null then "\(.icon_location) (index \(.icon_index | text))" else "" end), mono: true},
              {key: "Window", value: (.window_style | text)},
              {key: "Hotkey", value: (.hotkey | text)},
              {key: "Target created", value: (.target_times.created | text)},
              {key: "Target modified", value: (.target_times.modified | text)},
              {key: "Target accessed", value: (.target_times.accessed | text)},
              {key: "Target size", value: (if (.target_size // 0) > 0 then "\(.target_size) bytes" else "" end)},
              {key: "Link flags", value: (.link_flags | join(", "))},
              {key: "LnkParse3", value: (.version | text)}
            ] | map(select(.value != "")))
          } ]
        + (if $s.lolbin then [{type: "callout", level: "warn",
             text: "The shortcut runs \(.target) with arguments: a system binary that runs code it is given (\($s.technique.id) \($s.technique.name))."}] else [] end)
        + (if $s.appended_executable then [{type: "callout", level: "warn",
             text: "An executable is appended after the shortcut (\(.appended.size) bytes at offset \(.appended.offset)); it was extracted for analysis."}]
           elif .appended != null then [{type: "callout", level: "info",
             text: "\(.appended.size) bytes (\(.appended.format)) are appended after the shortcut; they were extracted for analysis."}] else [] end)
        + (if $s.padded_arguments then [{type: "callout", level: "warn",
             text: "The arguments contain a long run of whitespace, which pushes the rest out of view in the shortcut's properties."}] else [] end)
        + (if $s.long_command_line then [{type: "callout", level: "info",
             text: "The command line is \(.command_line | length) characters long; Explorer shows only the first 260."}] else [] end)
        + (if $s.minimised then [{type: "callout", level: "info", text: "The shortcut starts its target minimised."}] else [] end)
        + (if $s.borrowed_icon then [{type: "callout", level: "info",
             text: "The icon comes from \(.icon_location), not from the target."}] else [] end)
      )
    },
    (if .machine_id != null or (.droids | length) > 0 or .volume.serial != null or .network_share != null then {
      id: "origin",
      title: "Where the shortcut was made",
      blocks: [{
        type: "kv",
        pairs: ([
          {key: "Machine (NetBIOS name)", value: (.machine_id | text), mono: true},
          {key: "MAC addresses", value: (.mac_addresses | join(", ")), mono: true},
          {key: "Object ids", value: (.droids | join(", ")), mono: true},
          {key: "Drive type", value: (.volume.drive_type | text)},
          {key: "Volume serial", value: (.volume.serial | text), mono: true},
          {key: "Volume label", value: (.volume.label | text)},
          {key: "Network share", value: (.network_share | text), mono: true}
        ] | map(select(.value != "")))
      }]
    } else empty end),
    (if (.extracted | length) > 0 then {
      id: "extracted",
      title: "Files extracted from the shortcut",
      blocks: [table(
        [{key: "name", label: "File", type: "mono"}, {key: "content", label: "Content"}, {key: "size", label: "Size", type: "number"}];
        .extracted
      )]
    } else empty end),
    (if (.id_list | length) > 0 then {
      id: "id-list",
      title: "Shell item id list",
      collapsed: true,
      blocks: [table(
        [{key: "class", label: "Item"}, {key: "name", label: "Name", type: "mono"}, {key: "modified", label: "Modified", type: "datetime"}];
        [.id_list[] | {class, name: (.volume_name // ([.extension_blocks[]? | .long_name | select(. != null)] | first) // .primary_name // .sort_index // .guid),
                       modified: .modification_time}]
      )]
    } else empty end),
    (if (.extra_blocks | length) > 0 then {
      id: "extra-blocks",
      title: "Shortcut extra data blocks",
      collapsed: true,
      blocks: [{type: "json", data: .extra_blocks, collapsed: true}]
    } else empty end)
  ],
  raw: {target, arguments, machine_id, mac_addresses, signals, appended}
}
| if .verdict == null then del(.verdict) else . end
# The report topic of each section: what it is about.
| .sections |= map(.topic = {
    overview: "summary",
    origin: "metadata",
    extracted: "embedded",
    "id-list": "structure",
    "extra-blocks": "structure"
  }[.id])
