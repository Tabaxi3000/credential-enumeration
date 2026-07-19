# csv.nim
#
# CSV report serializer
#
# Emits one row per finding for spreadsheet, SIEM import, and data
# analysis workflows. Fields are RFC-4180 escaped: any value
# containing a comma, quote, or newline is wrapped in double quotes
# with internal quotes doubled. reportToCsv builds the full document
# (header + rows) as a string so it is trivially unit-testable;
# renderCsv writes it to stdout and optionally a file.
#
# Connects to:
#   types.nim - Report, Finding

{.push raises: [].}

import std/strutils
import ../types

const CsvHeader =
  "severity,category,path,permissions,modified,size,description,remediation"

proc csvEscape*(s: string): string =
  if s.contains(',') or s.contains('"') or s.contains('\n') or s.contains('\r'):
    "\"" & s.replace("\"", "\"\"") & "\""
  else:
    s

proc reportToCsv*(report: Report): string =
  var lines: seq[string] = @[CsvHeader]
  for res in report.results:
    for f in res.findings:
      let row = [
        $f.severity, $f.category, f.path, f.permissions, f.modified, $f.size,
        f.description, f.remediation,
      ]
      var cells: seq[string] = @[]
      for c in row:
        cells.add(csvEscape(c))
      lines.add(cells.join(","))
  lines.join("\n") & "\n"

proc renderCsv*(report: Report, outputPath: string) =
  let csv = reportToCsv(report)

  if outputPath.len > 0:
    try:
      writeFile(outputPath, csv)
    except CatchableError as e:
      try:
        stderr.writeLine "Warning: could not write to " & outputPath & ": " & e.msg
      except CatchableError:
        discard

  try:
    stdout.write csv
  except CatchableError:
    discard
