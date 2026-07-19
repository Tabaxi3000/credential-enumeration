# filters.nim
#
# Post-collection finding filters
#
# Two independent filters applied to a Report after collection:
# severity filtering (drop findings below a --min-severity threshold)
# and false-positive suppression (drop findings matched by a
# .credenum-ignore file). Both recompute the severity summary so
# downstream output and exit codes reflect the filtered set. The
# ignore file supports exact path rules, glob patterns, and
# category rules. A small dependency-free glob matcher handles
# * and ? without pulling in a regex engine.
#
# Connects to:
#   types.nim     - Report, Finding, Severity, Category
#   harvester.nim - applied after runCollectors, before rendering

{.push raises: [].}

import std/[strutils, os, options]
import types

type
  IgnoreRuleKind* = enum
    irkPath
    irkPattern
    irkCategory

  IgnoreRule* = object
    kind*: IgnoreRuleKind
    value*: string
    category*: Category

proc parseSeverity*(s: string): Option[Severity] =
  let want = s.strip().toLowerAscii()
  for sev in Severity:
    if $sev == want:
      return some(sev)
  none(Severity)

proc globMatch(text, pattern: string, ti, pi: int): bool =
  ## Recursive wildcard match: `*` matches any run (including path
  ## separators), `?` matches a single character.
  if pi == pattern.len:
    return ti == text.len
  case pattern[pi]
  of '*':
    if globMatch(text, pattern, ti, pi + 1):
      return true
    if ti < text.len:
      return globMatch(text, pattern, ti + 1, pi)
    return false
  of '?':
    if ti < text.len:
      return globMatch(text, pattern, ti + 1, pi + 1)
    return false
  else:
    if ti < text.len and text[ti] == pattern[pi]:
      return globMatch(text, pattern, ti + 1, pi + 1)
    return false

proc matchesGlob*(text, pattern: string): bool =
  globMatch(text, pattern, 0, 0)

proc recomputeSummary(report: var Report) =
  var summary: array[Severity, int]
  for res in report.results:
    for f in res.findings:
      inc summary[f.severity]
  report.summary = summary

proc applySeverityFilter*(report: var Report, minSev: Severity) =
  ## Drop findings below minSev (svInfo is the floor, so a no-op there).
  if minSev == svInfo:
    return
  for res in report.results.mitems:
    var kept: seq[Finding] = @[]
    for f in res.findings:
      if f.severity >= minSev:
        kept.add(f)
    res.findings = kept
  recomputeSummary(report)

proc expandPath(p: string): string =
  {.cast(raises: []).}:
    try:
      return expandTilde(p)
    except CatchableError:
      return p

proc loadIgnoreFile*(path: string): seq[IgnoreRule] =
  ## Parse a .credenum-ignore file. Lines are: `path: <p>`,
  ## `pattern: <glob>`, `category: <name>`, or a bare path. `#` starts
  ## a comment. Missing/unreadable files yield an empty rule set.
  result = @[]
  if path.len == 0 or not fileExists(path):
    return

  var content: string
  {.cast(raises: []).}:
    try:
      content = readFile(path)
    except CatchableError:
      return

  for rawLine in content.splitLines():
    var line = rawLine
    let hashPos = line.find('#')
    if hashPos >= 0:
      line = line[0 ..< hashPos]
    line = line.strip()
    if line.len == 0:
      continue

    if line.startsWith("path:"):
      result.add IgnoreRule(kind: irkPath, value: expandPath(line[5 ..^ 1].strip()))
    elif line.startsWith("pattern:"):
      result.add IgnoreRule(kind: irkPattern, value: line[8 ..^ 1].strip())
    elif line.startsWith("category:"):
      let name = line[9 ..^ 1].strip().toLowerAscii()
      for cat in Category:
        if $cat == name:
          result.add IgnoreRule(kind: irkCategory, value: name, category: cat)
          break
    else:
      result.add IgnoreRule(kind: irkPath, value: expandPath(line))

proc isIgnored*(f: Finding, rules: seq[IgnoreRule]): bool =
  for r in rules:
    case r.kind
    of irkPath:
      if f.path == r.value:
        return true
    of irkPattern:
      if matchesGlob(f.path, r.value):
        return true
    of irkCategory:
      if f.category == r.category:
        return true
  false

proc applyIgnores*(report: var Report, rules: seq[IgnoreRule]) =
  if rules.len == 0:
    return
  for res in report.results.mitems:
    var kept: seq[Finding] = @[]
    for f in res.findings:
      if not isIgnored(f, rules):
        kept.add(f)
    res.findings = kept
  recomputeSummary(report)
