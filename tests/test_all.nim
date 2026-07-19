# test_all.nim
#
# Unit tests for core utility and parsing functions
#
# Exercises exported helpers from four modules across eight test
# suites. redactValue covers short, long, exact-length, and empty
# strings. isPrivateKey validates detection of five PEM header
# formats (OpenSSH, RSA, ECDSA, DSA, PKCS8) and rejection of
# public keys and non-key content. isEncrypted checks for
# ENCRYPTED, bcrypt, and aes256-ctr markers versus unencrypted
# keys. matchesSecretPattern verifies detection of export-prefixed
# and bare KEY=/SECRET=/TOKEN=/PASSWORD= assignments while
# rejecting PATH exports and ordinary commands.
# matchesCommandPattern tests curl with auth headers and -u flag,
# wget with authorization header and password, mysql -p, psql
# password, and sshpass detection, rejecting safe commands.
# matchesExclude validates exact filename and directory segment
# matching without false positives on partial or embedded
# substrings. permissionSeverity confirms svInfo for nonexistent
# paths. parseModules tests single, multiple, whitespace-padded,
# full-set, empty, and unknown module string parsing. redactLine
# checks export-prefixed quoted, unquoted, and single-quoted value
# redaction plus passthrough for lines without an equals sign.
#
# Connects to:
#   types.nim              - Category enum values for parseModules
#   collectors/base.nim    - redactValue, matchesExclude,
#                             permissionSeverity
#   collectors/ssh.nim     - isPrivateKey, isEncrypted
#   collectors/history.nim - matchesSecretPattern,
#                             matchesCommandPattern, redactLine
#   harvester.nim          - parseModules

import std/[unittest, strutils, options, json, os]
import types
import collectors/base
import collectors/ssh
import collectors/history
import harvester
import filters
import remediation
import output/csv
import output/sarif

proc mkFinding(
    cat: Category, sev: Severity, path: string, desc = "", perms = "0600"
): Finding =
  Finding(
    path: path,
    category: cat,
    severity: sev,
    description: desc,
    permissions: perms,
    modified: "unknown",
    size: 0,
  )

proc mkReport(findings: seq[Finding]): Report =
  var summary: array[Severity, int]
  for f in findings:
    inc summary[f.severity]
  Report(
    metadata: ReportMetadata(
      timestamp: "", target: "/home/x", version: "0.1.0", durationMs: 0, modules: @[]
    ),
    results:
      @[
        CollectorResult(
          name: "test", category: catSsh, findings: findings, durationMs: 0, errors: @[]
        )
      ],
    summary: summary,
  )

suite "redactValue":
  test "short value fully redacted":
    check redactValue("abc", 4) == "***"

  test "value longer than showChars":
    check redactValue("mysecret", 4) == "myse****"

  test "exact showChars length":
    check redactValue("abcd", 4) == "****"

  test "empty string":
    check redactValue("", 4) == ""

suite "isPrivateKey":
  test "OpenSSH key":
    check isPrivateKey("-----BEGIN OPENSSH PRIVATE KEY-----\ndata")

  test "RSA key":
    check isPrivateKey("-----BEGIN RSA PRIVATE KEY-----\ndata")

  test "ECDSA key":
    check isPrivateKey("-----BEGIN EC PRIVATE KEY-----\ndata")

  test "DSA key":
    check isPrivateKey("-----BEGIN DSA PRIVATE KEY-----\ndata")

  test "generic PKCS8 key":
    check isPrivateKey("-----BEGIN PRIVATE KEY-----\ndata")

  test "public key rejected":
    check isPrivateKey("-----BEGIN PUBLIC KEY-----\ndata") == false

  test "random text rejected":
    check isPrivateKey("this is not a key") == false

  test "empty string rejected":
    check isPrivateKey("") == false

suite "isEncrypted":
  test "ENCRYPTED marker":
    check isEncrypted(
      "-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\ndata"
    )

  test "bcrypt marker":
    check isEncrypted(
      "-----BEGIN OPENSSH PRIVATE KEY-----\nbcrypt\ndata"
    )

  test "aes256-ctr marker":
    check isEncrypted("data with aes256-ctr in it")

  test "unencrypted key":
    check isEncrypted(
      "-----BEGIN OPENSSH PRIVATE KEY-----\nAAAAB3NzaC1\ndata"
    ) == false

suite "matchesSecretPattern":
  test "export with KEY=":
    check matchesSecretPattern("export API_KEY=some_value")

  test "export with SECRET=":
    check matchesSecretPattern(
      "export AWS_SECRET_ACCESS_KEY=abc123"
    )

  test "bare TOKEN= at start":
    check matchesSecretPattern("TOKEN=abcdef12345")

  test "bare PASSWORD=":
    check matchesSecretPattern("PASSWORD=hunter2")

  test "non-secret assignment":
    check matchesSecretPattern("export PATH=/usr/bin") == false

  test "ordinary command":
    check matchesSecretPattern("ls -la /tmp") == false

  test "empty string":
    check matchesSecretPattern("") == false

suite "matchesCommandPattern":
  test "curl with auth header":
    check matchesCommandPattern(
      "curl -H \"Authorization: Bearer token\" https://api.example.com"
    )

  test "curl with lowercase -h auth":
    check matchesCommandPattern(
      "curl -h \"authorization: bearer token\" https://api.example.com"
    )

  test "curl with -u flag":
    check matchesCommandPattern(
      "curl -u user:pass https://api.example.com"
    )

  test "wget with authorization header":
    check matchesCommandPattern(
      "wget --header=\"Authorization: Basic abc\" https://example.com"
    )

  test "wget with password":
    check matchesCommandPattern(
      "wget --password=secret https://files.example.com/data.zip"
    )

  test "mysql with -p flag":
    check matchesCommandPattern("mysql -u root -psecret mydb")

  test "psql with password":
    check matchesCommandPattern(
      "psql password=secret host=db.example.com"
    )

  test "sshpass command":
    check matchesCommandPattern("sshpass -p 'mypass' ssh user@host")

  test "safe curl rejected":
    check matchesCommandPattern("curl https://example.com") == false

  test "safe git command rejected":
    check matchesCommandPattern("git push origin main") == false

  test "empty string rejected":
    check matchesCommandPattern("") == false

suite "matchesExclude":
  test "exact filename match":
    check matchesExclude("/home/user/.env", @[".env"])

  test "directory segment match":
    check matchesExclude("/home/user/.git/config", @[".git"])

  test "no false positive on partial name":
    check matchesExclude(
      "/home/user/.venv/lib/site.py", @[".env"]
    ) == false

  test "no match on embedded substring":
    check matchesExclude(
      "/home/user/environment/data", @[".env"]
    ) == false

  test "empty patterns":
    check matchesExclude("/home/user/.env", @[]) == false

suite "permissionSeverity":
  test "returns svInfo for unreadable path":
    check permissionSeverity("/nonexistent/path/abc123") == svInfo

suite "parseModules":
  test "single module":
    check parseModules("ssh") == @[catSsh]

  test "multiple modules":
    let mods = parseModules("ssh,git,cloud")
    check mods.len == 3
    check mods.contains(catSsh)
    check mods.contains(catGit)
    check mods.contains(catCloud)

  test "with whitespace":
    let mods = parseModules(" browser , keyring ")
    check mods.len == 2
    check mods.contains(catBrowser)
    check mods.contains(catKeyring)

  test "all modules":
    let mods = parseModules(
      "browser,ssh,cloud,history,keyring,git,apptoken"
    )
    check mods.len == 7

  test "empty string":
    check parseModules("").len == 0

  test "unknown module ignored":
    check parseModules("fake,nonexistent").len == 0

suite "redactLine":
  test "export with quoted value":
    let got = redactLine("export KEY=\"secret\"")
    check got.contains("KEY=")
    check got.contains("\"") == false

  test "export with unquoted value":
    let got = redactLine("export API_KEY=mysecretvalue")
    check got.contains("API_KEY=")
    check got.contains("myse")
    check got.contains("cretvalue") == false

  test "no equals sign":
    check redactLine("no assignment here") == "no assignment here"

  test "single-quoted value":
    let got = redactLine("export TOKEN='abcdefgh'")
    check got.contains("TOKEN=")
    check got.contains("'") == false

suite "parseSeverity":
  test "known levels parse":
    check parseSeverity("high") == some(svHigh)
    check parseSeverity("CRITICAL") == some(svCritical)
    check parseSeverity(" info ") == some(svInfo)
  test "unknown returns none":
    check parseSeverity("bogus").isNone

suite "matchesGlob":
  test "star matches any run including separators":
    check matchesGlob("/home/x/foo.test.kdbx", "*.test.kdbx")
    check matchesGlob("/a/b/c", "/a/*")
  test "question mark matches single char":
    check matchesGlob("abc", "a?c")
    check not matchesGlob("abbc", "a?c")
  test "non-match":
    check not matchesGlob("abc", "a*d")

suite "applySeverityFilter":
  test "drops findings below threshold and recomputes summary":
    var report = mkReport(
      @[
        mkFinding(catSsh, svCritical, "/c"),
        mkFinding(catSsh, svHigh, "/h"),
        mkFinding(catSsh, svLow, "/l"),
        mkFinding(catSsh, svInfo, "/i"),
      ]
    )
    applySeverityFilter(report, svHigh)
    check report.results[0].findings.len == 2
    check report.summary[svHigh] == 1
    check report.summary[svCritical] == 1
    check report.summary[svLow] == 0
  test "info threshold is a no-op":
    var report = mkReport(@[mkFinding(catSsh, svLow, "/l")])
    applySeverityFilter(report, svInfo)
    check report.results[0].findings.len == 1

suite "ignore rules":
  test "isIgnored by exact path":
    let rules = @[IgnoreRule(kind: irkPath, value: "/home/x/.ssh/test_key")]
    check isIgnored(mkFinding(catSsh, svHigh, "/home/x/.ssh/test_key"), rules)
    check not isIgnored(mkFinding(catSsh, svHigh, "/home/x/.ssh/id_rsa"), rules)
  test "isIgnored by glob pattern":
    let rules = @[IgnoreRule(kind: irkPattern, value: "*.test.kdbx")]
    check isIgnored(mkFinding(catKeyring, svHigh, "/home/x/vault.test.kdbx"), rules)
    check not isIgnored(mkFinding(catKeyring, svHigh, "/home/x/vault.kdbx"), rules)
  test "isIgnored by category":
    let rules = @[IgnoreRule(kind: irkCategory, value: "ssh", category: catSsh)]
    check isIgnored(mkFinding(catSsh, svHigh, "/a"), rules)
    check not isIgnored(mkFinding(catGit, svHigh, "/a"), rules)
  test "loadIgnoreFile parses all rule kinds":
    let path = getTempDir() / "credenum_test.ignore"
    writeFile(
      path,
      "# comment\n" & "pattern: *.test.kdbx\n" & "category: git\n" &
        "/absolute/path   # trailing comment\n",
    )
    let rules = loadIgnoreFile(path)
    removeFile(path)
    check rules.len == 3
    check rules[0].kind == irkPattern
    check rules[1].kind == irkCategory and rules[1].category == catGit
    check rules[2].kind == irkPath
  test "applyIgnores removes matched findings":
    var report = mkReport(
      @[mkFinding(catSsh, svHigh, "/keep"), mkFinding(catSsh, svHigh, "/drop")]
    )
    applyIgnores(report, @[IgnoreRule(kind: irkPath, value: "/drop")])
    check report.results[0].findings.len == 1
    check report.results[0].findings[0].path == "/keep"
    check report.summary[svHigh] == 1

suite "remediation":
  test "ssh bad permissions -> chmod":
    let f = mkFinding(catSsh, svHigh, "/home/x/.ssh/id_rsa", "world-readable permissions")
    check remediationFor(f) == "chmod 0600 /home/x/.ssh/id_rsa"
  test "unencrypted ssh key -> ssh-keygen":
    let f = mkFinding(catSsh, svHigh, "/home/x/.ssh/id_rsa", "unencrypted private key")
    check remediationFor(f).startsWith("ssh-keygen -p -f")
  test "git-credentials -> credential helper":
    let f = mkFinding(catGit, svHigh, "/home/x/.git-credentials", "plaintext token")
    check remediationFor(f).contains("credential.helper cache")
  test "applyRemediation fills field":
    var report = mkReport(@[mkFinding(catHistory, svMedium, "/home/x/.bash_history", "secret in history")])
    applyRemediation(report)
    check report.results[0].findings[0].remediation.len > 0

suite "csv output":
  test "escapes commas and quotes":
    check csvEscape("plain") == "plain"
    check csvEscape("a,b") == "\"a,b\""
    check csvEscape("say \"hi\"") == "\"say \"\"hi\"\"\""
  test "reportToCsv has header plus one row per finding":
    let report = mkReport(
      @[mkFinding(catSsh, svHigh, "/a", "desc, with comma"), mkFinding(catGit, svLow, "/b")]
    )
    let lines = reportToCsv(report).strip().splitLines()
    check lines.len == 3
    check lines[0].startsWith("severity,category,path")
    check lines[1].contains("\"desc, with comma\"")

suite "sarif output":
  test "valid 2.1.0 envelope with mapped levels":
    let report = mkReport(
      @[mkFinding(catSsh, svCritical, "/a", "critical finding"), mkFinding(catGit, svLow, "/b", "low finding")]
    )
    let node = reportToSarif(report)
    check node["version"].getStr() == "2.1.0"
    check node["runs"][0]["tool"]["driver"]["name"].getStr() == "credenum"
    let results = node["runs"][0]["results"]
    check results.len == 2
    check results[0]["level"].getStr() == "error"
    check results[1]["level"].getStr() == "note"
    check results[0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"].getStr() == "/a"
