# Turns the clamav-scan JSON document (`clamav-scan <sample>`, see
# images/clamav/clamav-scan.py) into a malbox report.
# malbox-container-tools fills in `plugin` and `schema_version`.
#
# Verdict:
#   - a signature detection                 -> malicious,  score 80, confidence medium
#   - only heuristic (Heuristics.*, PUA.*)  -> suspicious, score 40, confidence low
#   - nothing found                         -> no verdict (no signature is no proof of safety)
# Scan limits (Heuristics.Limits.Exceeded.*) are notes: the file was not
# scanned completely, which says nothing about the sample.
# Indicators: each detection name as `detection.av_label`.

[.detections[] | select(.heuristic | not)] as $signatures
| [.detections[] | select(.heuristic)] as $heuristics
| {
  summary: (
    (if (.detections | length) > 0
     then "\(.detections | length) \(if (.detections | length) == 1 then "detection" else "detections" end): "
          + (.detections[:3] | map(.signature) | join(", "))
          + (if (.detections | length) > 3 then ", …" else "" end)
     else "No detection" end)
    + (if (.limits_exceeded | length) > 0 then " (scan limits exceeded)" else "" end)
  ),
  verdict: (
    if ($signatures | length) > 0 then {classification: "malicious", score: 80, confidence: "medium"}
    elif ($heuristics | length) > 0 then {classification: "suspicious", score: 40, confidence: "low"}
    else null end
  ),
  indicators: [.detections[] | {kind: "detection.av_label", value: .signature, context: "ClamAV \(if .heuristic then "heuristic" else "signature" end)"}],
  sections: [
    {
      id: "overview",
      title: "ClamAV scan",
      blocks: (
        [ {
            type: "kv",
            pairs: ([
              {key: "Detections", value: "\(.detections | length)"},
              {key: "Engine", value: "ClamAV \(.engine)"},
              {key: "Database version", value: (.database_version // "")},
              {key: "Database date", value: (.database_date // "")},
              {key: "Scan time", value: "\(.scan_seconds) s"}
            ] | map(select(.value != "")))
          } ]
        + [ $signatures[] | {type: "callout", level: "error", text: "ClamAV signature \(.signature)"} ]
        + [ $heuristics[] | {type: "callout", level: "warn", text: "ClamAV heuristic \(.signature)"} ]
        + (if (.limits_exceeded | length) > 0 then [{type: "callout", level: "note",
             text: "ClamAV stopped short of scanning everything (\(.limits_exceeded | map(ltrimstr("Heuristics.Limits.Exceeded.")) | join(", "))): parts of the file were not scanned."}] else [] end)
        + [ .errors[] | {type: "callout", level: "note", text: "clamd: \(.)"} ]
      )
    },
    (if (.detections | length) > 0 then {
      id: "detections",
      title: "ClamAV detections",
      blocks: [{
        type: "table",
        columns: [
          {key: "signature", label: "Signature", type: "mono"},
          {key: "platform", label: "Platform"},
          {key: "category", label: "Category"},
          {key: "kind", label: "Kind"}
        ],
        rows: [.detections[] | {signature, platform, category, kind: (if .heuristic then "heuristic" else "signature" end)}],
        sortable: true,
        searchable: true
      }]
    } else empty end)
  ],
  raw: {engine, database_version, database_date, detections: (.detections | map(.signature)), limits_exceeded, scan_seconds}
}
| if .verdict == null then del(.verdict) else . end
# The report topic of each section: what it is about.
| .sections |= map(.topic = {
    overview: "detections",
    detections: "detections"
  }[.id])
