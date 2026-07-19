# sarif.nim
#
# SARIF 2.1.0 report serializer
#
# Emits Static Analysis Results Interchange Format, the schema used
# by GitHub Code Scanning and other security platforms. Each
# collector Category becomes a SARIF rule; each Finding becomes a
# result whose level maps from Severity (critical/high -> error,
# medium -> warning, low/info -> note) and whose physicalLocation is
# the finding's file path. reportToSarif builds the JsonNode tree
# (unit-testable) and renderSarif prints/writes it.
#
# Connects to:
#   types.nim  - Report, Finding, Severity, Category
#   config.nim - AppVersion, ModuleNames, ModuleDescriptions

{.push raises: [].}

import std/[json, sets]
import ../types
import ../config

proc sarifLevel(sev: Severity): string =
  case sev
  of svCritical, svHigh: "error"
  of svMedium: "warning"
  of svLow, svInfo: "note"

proc buildRules(report: Report): JsonNode =
  result = newJArray()
  {.cast(raises: []).}:
    var seen = initHashSet[Category]()
    for res in report.results:
      for f in res.findings:
        if f.category in seen:
          continue
        seen.incl(f.category)
        let rule = newJObject()
        rule["id"] = newJString(ModuleNames[f.category])
        rule["name"] = newJString(ModuleNames[f.category])
        let shortDesc = newJObject()
        shortDesc["text"] = newJString(ModuleDescriptions[f.category])
        rule["shortDescription"] = shortDesc
        result.add(rule)

proc buildResult(f: Finding): JsonNode =
  result = newJObject()
  {.cast(raises: []).}:
    result["ruleId"] = newJString(ModuleNames[f.category])
    result["level"] = newJString(sarifLevel(f.severity))

    let message = newJObject()
    message["text"] = newJString(f.description)
    result["message"] = message

    let artifact = newJObject()
    artifact["uri"] = newJString(f.path)
    let physical = newJObject()
    physical["artifactLocation"] = artifact
    let location = newJObject()
    location["physicalLocation"] = physical
    let locations = newJArray()
    locations.add(location)
    result["locations"] = locations

    let props = newJObject()
    props["severity"] = newJString($f.severity)
    props["category"] = newJString($f.category)
    if f.permissions.len > 0:
      props["permissions"] = newJString(f.permissions)
    if f.remediation.len > 0:
      props["remediation"] = newJString(f.remediation)
    result["properties"] = props

proc reportToSarif*(report: Report): JsonNode =
  result = newJObject()
  {.cast(raises: []).}:
    result["version"] = newJString("2.1.0")
    result["$schema"] =
      newJString("https://json.schemastore.org/sarif-2.1.0.json")

    let driver = newJObject()
    driver["name"] = newJString(BinaryName)
    driver["version"] = newJString(AppVersion)
    driver["rules"] = buildRules(report)

    let tool = newJObject()
    tool["driver"] = driver

    let results = newJArray()
    for res in report.results:
      for f in res.findings:
        results.add(buildResult(f))

    let run = newJObject()
    run["tool"] = tool
    run["results"] = results

    let runs = newJArray()
    runs.add(run)
    result["runs"] = runs

proc renderSarif*(report: Report, outputPath: string) =
  let root = reportToSarif(report)
  let pretty = root.pretty(2)

  if outputPath.len > 0:
    try:
      writeFile(outputPath, pretty & "\n")
    except CatchableError as e:
      try:
        stderr.writeLine "Warning: could not write to " & outputPath & ": " & e.msg
      except CatchableError:
        discard

  try:
    stdout.writeLine pretty
  except CatchableError:
    discard
