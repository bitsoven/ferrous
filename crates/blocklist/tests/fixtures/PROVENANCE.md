# Phase 1 blocklist test fixtures — provenance

All sources were fetched on **2026-12-14** (UTC) with `curl -sS -L` from the
working directory of a scratch/temp area; only the fixture files listed below
were written into this directory.

## Raw source snapshots (for reproduction)

| Key | URL | Size (bytes) | SHA-256 of fetched body |
|---|---|---|---|
| stevenblack | https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts | 2,739,162 | `72e830823b948cc113c1d76fbc88f20c64319e9c0573cd0d9267f38aa365fa27` |
| adguard | https://adguardteam.github.io/AdGuardSDNSFilter/Filters/filter.txt | 5,024,799 | `bed88950fe58b360f25eaddc4208b1548fab53d50e8759af9ce82fbd761b5ba5` |
| oisd | https://small.oisd.nl/ | 1,450,297 | `025d29413fa8acdd1dc2dc41242e950cf1d12822a632e4dc2481b305f17e3b98` |
| tranco zip | https://tranco-list.eu/top-1m.csv.zip (redirects to `/download/daily/top-1m.csv.zip`) | 9,685,321 | `98de56b0500c35d798bb83c3de0495d8dd7ca37458a38845f63de4c7c791cf39` |
| tranco csv (unzipped `top-1m.csv`, CRLF, 1,000,000 rows) | inside the zip above | 22,697,031 | `df87f69bbdf9de219fce116524326f63cd47c1ed5fca94f278006dd151170480` |

Fetch commands:

```sh
curl -sS -L -o stevenblack.hosts https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts
curl -sS -L -o adguard-filter.txt https://adguardteam.github.io/AdGuardSDNSFilter/Filters/filter.txt
curl -sS -L -o oisd-small.txt https://small.oisd.nl/
curl -sS -L -o tranco.zip https://tranco-list.eu/top-1m.csv.zip
unzip -q tranco.zip top-1m.csv
```

Snapshot notes from the files themselves / HTTP headers:
- StevenBlack header: `# Date: 13 December 2026 20:45:15 (UTC)`, `# Number of unique domains: 90,754`, 97,588 lines.
- AdGuard DNS filter: `! Last modified: 2026-12-14T14:13:27.944Z`, 207,072 lines.
- OISD small: `! Version: 202612141206`, `! Last modified: 2026-12-14T12:06:46+0000`, `! Entries: 64937`, 64,948 lines.
- Tranco `top-1m.csv`: zip entry timestamp 2026-12-13 22:20; 1,000,000 rows of `rank,domain` (CRLF line endings in the CSV).

License notes (only what the sources state):
- **StevenBlack/hosts**: the `hosts` file header states no license; the GitHub repo (`StevenBlack/hosts`) declares **MIT** (`license.txt`, GitHub API `license.spdx_id = MIT`).
- **AdGuard DNS filter**: filter header line `! License: https://github.com/AdguardTeam/AdguardSDNSFilter/blob/master/LICENSE`; that `LICENSE` file fetched on 2026-12-14 is **GNU GPL v3**.
- **OISD small**: filter header line `! License: https://github.com/sjhgvr/oisd/blob/main/LICENSE`; that `LICENSE` file fetched on 2026-12-14 is **GNU GPL v3**.
- **Tranco**: the downloaded archive contains only `top-1m.csv` (rank,domain) and states no license in the payload; no license field is present in the zip. Cite Tranco (tranco-list.eu) as the source.

---

## A. `stevenblack.hosts.sample` — 64 lines

- Source: `stevenblack.hosts` (StevenBlack unified hosts, URL above), fetched 2026-12-14.
- Derivation: verbatim lines **1–64** of the fetched file, copied unchanged with `sed -n '1,64p'`. No lines added, removed, reordered, or edited.
- Contents: header comment block (lines 1–13), blank line (14), localhost/broadcast special lines including `127.0.0.1 localhost`, `255.255.255.255 broadcasthost`, `::1 localhost`, `fe80::1%lo0 localhost`, `ff00::0 ip6-localnet`, `0.0.0.0 0.0.0.0` (lines 15–28), section comments and blank lines (29–39), then 25 normal `0.0.0.0 <domain>` entries (lines 40–64, from `ad-assets.futurecdn.net` through `www.30-day-change.com`).
- Inline comments: the fetched file does have inline-comment lines (`0.0.0.0 docs.pipenv.org # https://github.com/StevenBlack/hosts/issues/1635` at line 1817; many more like `0.0.0.0 xvtelink.com # ads with redirects` at line 1842, and `0.0.0.0 mailmetromedia.amp.permutive.com #ad` at line 1848), but the first of them is 1,753 lines below the end of the only contiguous region that contains the header and special lines, so a single contiguous ~60-line excerpt cannot contain both. This sample includes the unusual/special lines instead; line 1817 is quoted above for reference and is **not** in the sample.

## B. `adguard-dns-filter.txt.sample` — 109 lines

- Source: `adguard-filter.txt` (AdGuard DNS filter, URL above), fetched 2026-12-14.
- Derivation: verbatim concatenation of **two** contiguous ranges of the fetched file, copied unchanged with `sed`:
  - lines **1032–1125** (94 lines) → sample lines 1–94
  - lines **193364–193378** (15 lines) → sample lines 95–109
- Nothing is inserted between the ranges (no separator lines or comments); everything in the sample is verbatim source text.
- Coverage (grep match counts over the sample):
  - `!` comment lines: 19 (e.g. `!+ PLATFORM(ios, ext_safari)`, `! Ads in emails`, `! https://github.com/AdguardTeam/AdguardFilters/issues/196097`)
  - plain `||domain^` rules (no modifier/wildcard/regex): 68
  - `||domain^$important`: 1 — sample line 14 (source line 1045): `||adsrvmedia.adk2.co^$important`
  - `@@||domain^` exceptions: 11 — sample lines 98–108 (source lines 193367–193376), e.g. `@@||ad.10010.com^`, `@@||img.ads.tvb.com^`
  - regex `/.../` rules: 2 — sample lines 78–79 (source lines 1109–1110): `/^88\.208\.22\.[1234]:/`, `/^88\.208\.22\.[1234]$/`
  - `*` wildcard rules: 5 — e.g. sample line 5 `||putrr*.com^` (line 1036), line 23 `||block.s*block.com^` (line 1054), lines 46/61/62
  - `.domain^` suffix rules: 2 — sample lines 8–9 (source lines 1039–1040): `.bbelements.com^`, `.doublepimp.com^`
  - bonus `$badfilter` rule: 1 — sample line 89 (source line 1120): `||tn.porngo.xxx^$badfilter`
  - also includes modifier markers `!+ PLATFORM(ios, ext_safari)` and `!+ NOT_OPTIMIZED` in the first excerpt.

## C. `oisd-small.txt.sample` — 64 lines

- Source: `oisd-small.txt` (OISD small, URL above), fetched 2026-12-14.
- Derivation: verbatim lines **1–64** of the fetched file, copied unchanged with `sed -n '1,64p'`.
- Contents: line 1 `[Adblock Plus]`; lines 2–11 `!` header comments (Version, Title, Description, Syntax, Entries, Last modified, Expires, License, Maintainer, Homepage); line 12 blank; lines 13–64 plain `||domain^` entries (`||0-02.net^` through `||054ii.com^`, 52 rules).

## D. `pihole-adlists.list` — 14 lines (one URL per line format)

- **Constructed, not copied** from a real install or example. The historical Pi-hole example files (`adlists.list` / `adlists.default` / template paths in `pi-hole/pi-hole` master and tags v4.3.2 / v5.x) returned HTTP 404 on 2026-12-14, and Pi-hole v5 stores active adlists in `gravity.db`; this file is a faithful hand-written v5 `adlists.list` following the documented format (one URL per line, `#` comments, blank lines ignored, applied with `pihole -g`).
- Contents: comment header + the three real blocklist URLs above, each preceded by a one-line comment; no other URLs. Fetched 2026-12-14 (the URLs are the ones verified in the raw snapshot table).

## E. `known_ad_500.txt` — 500 lines

- Source: `adguard-filter.txt` (AdGuard DNS filter, URL above), fetched 2026-12-14, SHA-256 `bed88950fe58b360f25eaddc4208b1548fab53d50e8759af9ce82fbd761b5ba5`.
- Sampling: scan the fetched file top-to-bottom and take the **first 500 lines that are pure plain rules** matching `^\|\|[a-z0-9.-]+\^$` and are not bare IPv4 addresses (e.g. `||154.199.255.184^` is skipped). No wildcard, modifier, exception, regex, or `.domain^` lines are used. In file order (not sorted); this is source lines 25–529. Each line is stripped of `||` and `^` and lowercased; nothing else changed.
- Examples: first line `modalbiclusterly.cyou`, last line `galiysana.vip`.
- Verification: all 500 are unique, match the required domain regex, and all 500 are present in the union of the three parsed blocklists.

## F. `known_clean_500.txt` — 500 lines

- Source: Tranco daily top-1M list, https://tranco-list.eu/top-1m.csv.zip (fetched 2026-12-14, redirects to the 2026-12-13 daily snapshot; zip SHA-256 `98de56b0500c35d798bb83c3de0495d8dd7ca37458a38845f63de4c7c791cf39`).
- Sampling: walked `top-1m.csv` in ascending rank (rank 1 upward) and took the first 500 unique domains that (a) match the required lowercase bare-domain regex, (b) do **not** equal any blocked domain and do not have any parent suffix that is a blocked domain, and (c) do not look ad/tracker-ish by name. The 500th accepted domain is at Tranco rank **554**, so the sampled rank range is **Tranco rank 1–554**; in that walk 45 candidates were rejected by the blocklist filter, 9 by the ad-ish name filter, and 0 by the regex, and none were duplicates. Output is in Tranco rank order.
- Blocklist filter: built the union of domains from all three fetched full lists (not from the samples):
  - StevenBlack hosts: lines whose first token is `0.0.0.0` and second token is a domain (inline `#` comments stripped; `0.0.0.0 0.0.0.0` skipped) → 90,753 domains.
  - OISD small: lines starting `||`, body up to `^`, `$`, `|` or `/`, skipping bodies containing `*` → 64,937 domains.
  - AdGuard DNS filter: non-comment, non-`@@` lines starting `||` (body up to `^`, `$`, `|` or `/`, skipping `*` and IPv4) and lines starting `.` (`^`-terminated suffix rules such as `.bbelements.com^`, skipping `*` and IPv4) → 204,583 domains.
  - Union: **295,675** unique blocked domains. For each clean candidate, the candidate and every parent suffix were checked against this set (e.g. for `a.b.example.com`: `a.b.example.com`, `b.example.com`, `example.com`, `com`).
- Ad-ish name filter: rejects a candidate if any non-TLD label contains any of the substrings `analytics`, `tracker`, `tracking`, `telemetry`, `doubleclick`, `adserver`, `adservice`, `adservices`, `advert`, `googletag`, `googlesyndication`, `adsystem`, `adnxs`, `metric`, `metrics`, `beacon`, `affiliate`, `sponsor`, `appsflyer`, `amplitude`, `mixpanel`, `dynatrace`, `datadog`, `klaviyo`, `list-manage`, `addtoany`, `pushy`, `onesignal`, `marketol`, `marketo`, `adobedc`, `omniture`, `demdex`, `krxd`, `exelator`, `adsrvr`, `adform`, `criteo`, `taboola`, `outbrain`, `popads`, `propellerads`, `adcash`; or matches the label-boundary regex `(^|[-0-9])(ad|ads|adserver|advert|advertising|track|tracker|tracking|pixel|pixels|stat|stats|click|clicks|promo|tag|tags|banner|banners)([-0-9]|$)`.
- Rejected as blocked (45, rank order): `googletagmanager.com`, `doubleclick.net`, `googlesyndication.com`, `2mdn.net`, `gvt2.com`, `crashlytics.com`, `forter.com`, `amazon-adsystem.com`, `google-analytics.com`, `omtrdc.net`, `app-measurement.com`, `scorecardresearch.com`, `app-analytics-services.com`, `googletagservices.com`, `criteo.com`, `mtgglobals.com`, `adtrafficquality.google`, `applovin.com`, `demdex.net`, `telecid.ru`, `online-metrix.net`, `googleadservices.com`, `casalemedia.com`, `vungle.com`, `appsflyer.com`, `cloudflareinsights.com`, `rubiconproject.com`, `clarity.ms`, `smartadserver.com`, `branch.io`, `dotomi.com`, `browser-intake-datadoghq.com`, `taboola.com`, `adnxs.com`, `nmrodam.com`, `tiktokpangle.us`, `statsigapi.net`, `braze.com`, `adsafeprotected.com`, `pangle.io`, `footprintdns.com`, `conviva.com`, `openx.net`, `inmobi.com`, `nr-data.net`.
- Rejected as ad/tracker-ish by name (9): `appsflyersdk.com`, `pushy.io`, `amplitude.com`, `datadoghq.com`, `dynatrace.com`, `adobedc.net`, `klaviyo.com`, `addtoany.com`, `list-manage.com`.
- Examples: first lines `google.com`, `cloudflare.com`, `ezviz7.com`, `amazonaws.com`, `facebook.com`; last lines `... nease.net`, `kaspersky-labs.com`, `firefox.com`, `mzstatic.com`, `mysql.com`.

## G. `PROVENANCE.md`

This file; written 2026-12-14 alongside the fixtures.

---

## Verification commands and results

Run from this fixtures directory unless noted. Let `SRC` be the temp directory holding the fetched raw files (`stevenblack.hosts`, `adguard-filter.txt`, `oisd-small.txt`, `top-1m.csv`).

### Verbatim excerpt checks (all passed, diff empty)

```sh
diff <(sed -n '1,64p' "$SRC/stevenblack.hosts") stevenblack.hosts.sample
diff <(sed -n '1032,1125p;193364,193378p' "$SRC/adguard-filter.txt") adguard-dns-filter.txt.sample
diff <(sed -n '1,64p' "$SRC/oisd-small.txt") oisd-small.txt.sample
```

### Line counts, uniqueness, regex (E and F)

```sh
wc -l known_ad_500.txt known_clean_500.txt          # 500 and 500
sort known_ad_500.txt | uniq -d                      # empty
sort known_clean_500.txt | uniq -d                   # empty
grep -nvE '^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$' known_ad_500.txt    # empty
grep -nvE '^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$' known_clean_500.txt # empty
grep -cE '^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$' known_ad_500.txt      # 500
grep -cE '^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$' known_clean_500.txt   # 500
```

### Rule-kind greps on B (`adguard-dns-filter.txt.sample`)

```sh
grep -c '^!' adguard-dns-filter.txt.sample                                  # 19 (comments)
grep -cE '^\|\|[a-z0-9.-]+\^$' adguard-dns-filter.txt.sample                # 68 (plain ||domain^)
grep -cE '^\|\|[a-z0-9.-]+\^\$important$' adguard-dns-filter.txt.sample     # 1
grep -cE '^@@\|\|[a-z0-9.-]+\^$' adguard-dns-filter.txt.sample              # 11
grep -cE '^/.*/$' adguard-dns-filter.txt.sample                             # 2 (regex)
grep -cE '^\|\|.*\*.*\^$' adguard-dns-filter.txt.sample                     # 5 (star wildcard)
grep -cE '^\.[a-z0-9.-]+\^$' adguard-dns-filter.txt.sample                  # 2 (.domain^)
grep -c 'badfilter' adguard-dns-filter.txt.sample                           # 1 (bonus)
```

### Semantic checks on E/F and samples

A Python verification script (kept in the scratch area, not in the repo) re-parsed all three full raw lists, rebuilt the 295,675-domain blocked union, checked A/B/C sample invariants, and asserted:

- PASS `oisd sample starts [Adblock Plus]`; `!` comments >= 5; plain `||domain^` >= 50
- PASS `stevenblack sample has header comments`; contains `127.0.0.1 localhost`, `255.255.255.255 broadcasthost`, `::1 localhost`, `fe80::1%lo0 localhost`, `ff00::0 ip6-localnet`, `0.0.0.0 0.0.0.0`; >= 20 plain `0.0.0.0 domain` entries
- PASS adguard sample has comments, plain rules, `$important`, `@@||domain^`, regex, `*` wildcard, `.domain^`, `$badfilter`
- PASS both E and F: 500 lines, no duplicates, every line matches the domain regex, lowercase/no trailing dot/whitespace
- PASS `known_ad`: all 500 domains present in the union of the 3 blocklists
- PASS `known_clean`: zero exact or parent-suffix overlap with any of the 3 blocklists
- PASS `known_clean`: every domain present in Tranco top-10k; actual Tranco rank range 1–554

## adguard-hostlist-compiled.sample

- Source: https://adguardteam.github.io/HostlistsRegistry/assets/filter_2.txt (AdAway Default Blocklist, compiled by AdGuard hostlist-compiler)
- Fetched: 2026-12-14
- Lines: verbatim lines 1–12 and 14–45 (header `!` comments, `#` comments, `127.0.0.1 <domain>` hosts lines).
- Why: real-world hybrid format — hosts entries under an ABP `!` header — that the first ABP parser skipped entirely (found when a user subscribed to filter_2 and got 0 blocked rules / 8562 skipped).
- Full file at fetch time: 10596 lines, 6540 hosts entries, including `127.0.0.1 doubleclick.net` at line 3566.
