# remediation.nim
#
# Per-finding remediation advice
#
# Turns each Finding into an actionable fix by matching on its
# category and description. Finding a credential is only half the
# job; telling the operator exactly which command restores good
# hygiene (chmod 0600, ssh-keygen -p, rotate the token) makes the
# tool actionable. remediationFor is a pure function of a Finding;
# applyRemediation fills the remediation field across a whole Report.
#
# Connects to:
#   types.nim     - Finding, Category, Report
#   harvester.nim - applyRemediation before rendering
#   output/*.nim  - remediation surfaced in json/terminal/csv/sarif

{.push raises: [].}

import std/strutils
import types

proc remediationFor*(f: Finding): string =
  let desc = f.description.toLowerAscii()
  case f.category
  of catSsh:
    if "unencrypted" in desc or "no passphrase" in desc:
      "ssh-keygen -p -f " & f.path & "   # add a passphrase"
    elif "permission" in desc or "world" in desc or "group" in desc:
      "chmod 0600 " & f.path
    else:
      ""
  of catCloud:
    if "world" in desc or "group" in desc or "permission" in desc:
      "chmod 0600 " & f.path
    else:
      "Rotate the exposed cloud credentials, then restrict the file to 0600"
  of catGit:
    if f.path.endsWith(".git-credentials") or "plaintext" in desc:
      "git config --global credential.helper cache   # then: rm " & f.path
    else:
      ""
  of catHistory:
    "Remove the secret line from " & f.path & " and rotate the exposed credential"
  of catApptoken:
    "Rotate the token, then restrict " & f.path & " to 0600"
  of catKeyring:
    "Keep the keystore locked and ensure it is not world/group readable"
  of catBrowser:
    "Restrict the browser profile permissions and enable a primary password"

proc applyRemediation*(report: var Report) =
  for res in report.results.mitems:
    for f in res.findings.mitems:
      if f.remediation.len == 0:
        f.remediation = remediationFor(f)
