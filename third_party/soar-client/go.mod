module github.com/meiyou313/Minab-Fum-VPN/third_party/soar-client

go 1.25.0

// Pinned exactly: Soar is pre-release and client/server protocol
// versions must match (docs/dns-tunnels.md). scripts/build_soar.py
// refuses to build if this pin changes without its own pin moving
// with it. v0.2.6 = upstream commit
// 2a113bf20907a305c6bfb4b0f49141a88a10b5ce (Apache-2.0).
require github.com/getlantern/soar v0.2.6

require (
	golang.org/x/crypto v0.52.0 // indirect
	golang.org/x/sys v0.45.0 // indirect
)
