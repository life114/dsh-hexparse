# dsh-hexparse

Agent tools for reverse analysis and network engineering, registered directly into DeepSeek Harness (no external process, read-only).

## Tools

| Tool | Purpose |
|---|---|
| `hex_convert` | text ↔ hex, and source-snippet → byte arrays. Recognizes `0xNN` arrays (C/C#/Java/JS/Python), `\xNN` escapes, IDA `NNh`, pure hex strings, decimal lists. Output styles: spaced / compact / csharp / js / ida / csv. Encodings: utf8, gbk, big5, shift_jis, euc-kr, utf16le/be, latin1. |
| `pattern_scan` | Search a binary file for an IDA-style wildcard pattern (`38 84 0C ?? ?? 75 0E`) or an encoded text string; reports offsets with surrounding hex+ASCII context. |
| `hexdump` | Canonical `offset | hex | ASCII` dump of any file region. |
| `ipv6_parse` | Full IPv6 breakdown: expanded / RFC 5952 compressed forms, 16 bytes, bit groups, type classification (GUA, link-local, ULA, multicast+scope, loopback, IPv4-mapped, 6to4, Teredo, NAT64, documentation), zone id, and with `/prefix` the network address, mask, range, wildcard and size. |

## Sidebar page

The plugin also registers a **Hex tools** panel in the sidebar: tabs for IPv6 parsing, text/source ↔ hex conversion, pattern scanning, and hexdump — running the exact same implementations the agent tools use (owner-only fetch route /api/hexparse/execute).

## Typical flow (reverse analysis)

1. Grab a `byte[] { 0x38, 0x84, 0x0C, ... }` from the target's source → `hex_convert(direction=source2bytes)`
2. Locate it in the shipped binary → `pattern_scan(path=..., pattern="38 84 0C ?? ?? ...")`
3. Inspect the hit → `hexdump(path=..., offset=<hit>, length=256)`

## Limits

- Files up to 256 MiB per scan; hexdump ≤ 4 KiB per call; pattern_scan ≤ 1000 matches.
- Read-only: the plugin never writes files or touches the network.
