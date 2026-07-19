# credenum.nimble

version       = "0.1.0"
description   = "Post-access credential exposure detection for Linux systems"
srcDir        = "src"
binDir        = "bin"
bin           = @["credenum"]
namedBin      = {"harvester": "credenum"}.toTable

requires "nim >= 2.2.0"
