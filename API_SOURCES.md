# Domain/Subdomain Intelligence API Sources

**Last Updated:** December 20, 2025
**Test Domain:** cyfinoid.com

## Requirements for Integration

1. **No API Key Required** - Must work without authentication
2. **CORS Compliant** - Must have proper CORS headers or work from browser
3. **JSON Response** - Must return structured JSON data
4. **Reliable** - Must provide consistent, useful domain/subdomain intelligence

---

## Currently Integrated Sources ✅

### 1. crt.sh (Certificate Transparency)
- **Endpoint:** `https://crt.sh/?q=%25.{domain}&output=json`
- **Category:** SSL/TLS Certificate Intelligence
- **Method:** GET
- **Response Format:** JSON array
- **Authentication:** None required
- **CORS:** Works with explicit CORS mode
- **Test Command:**
```bash
curl -s "https://crt.sh/?q=%25.cyfinoid.com&output=json" | head -50
```
- **Status:** ✅ **INTEGRATED** - Working well, provides comprehensive subdomain discovery from CT logs
- **Notes:** Sometimes slow to respond (10-30s), has fallback handling for CORS issues

### 2. SSLMate CT Search API (formerly Cert Spotter)
- **Endpoint:** `https://api.certspotter.com/v1/issuances?domain={domain}&include_subdomains=true&expand=dns_names`
- **Category:** SSL/TLS Certificate Intelligence
- **Method:** GET
- **Response Format:** JSON array
- **Authentication:** None required
- **CORS:** Yes
- **Update 2026-12-03 (Issue #17 TLSA pin verification):** now also used by `verifyTLSAPins()` in `dns-analyzer.js` to positively match DANE TLSA pins: the response's `pubkey_sha256` / `cert_sha256` fields are compared against TLSA association data (selector 1 → `pubkey_sha256`, selector 0 → `cert_sha256`, matching type 1). Verified live for `mox.wisser.se`: both TLSA pins matched exactly. Pin queries use `include_subdomains=false` (single-hostname budget) and follow the `after` cursor for up to 3 pages; truncated listings downgrade mismatches to unverifiable. Per-pin verdicts: ok / revoked / unmatched / unverifiable / unsupported / unavailable (an `expired` verdict exists defensively but the API normally lists only unexpired issuances; `revoked` reflects the API's revocation flag). All matching issuances are evaluated, so key-reuse renewals keep the pin "ok" when a live renewal exists. Only the hostname is sent; no analysis data leaves the device. Per-certificate signature-hash and key-size judgment remains impossible client-side (crt.sh cert-download endpoint `crt.sh/?d=<id>` serves no CORS headers — verified 2026-12-03 — while its JSON API does: `ACAO: *`).
- **Test Command:**
```bash
curl -s "https://api.certspotter.com/v1/issuances?domain=cyfinoid.com&include_subdomains=true&expand=dns_names" | head -50
```
- **Response Example:**
```json
[
  {
    "id": "8741020538",
    "dns_names": ["*.cyfinoid.com", "cyfinoid.com"],
    "not_before": "2024-11-24T00:00:00Z",
    "not_after": "2025-11-24T23:59:59Z"
  }
]
```
- **Status:** ✅ **INTEGRATED** - Excellent source, replaced deprecated v0 API
- **Documentation:** https://sslmate.com/help/reference/ct_search_api_v1

### 3. HackerTarget
- **Endpoint:** `https://api.hackertarget.com/hostsearch/?q={domain}`
- **Category:** Subdomain Enumeration
- **Method:** GET
- **Response Format:** Text (comma-separated: subdomain,ip)
- **Authentication:** None required (rate limited for anonymous)
- **CORS:** Yes
- **Test Command:**
```bash
curl -s "https://api.hackertarget.com/hostsearch/?q=cyfinoid.com" | head -20
```
- **Response Example:**
```
deployment.cyfinoid.com,76.76.21.21
github.cyfinoid.com,76.76.21.98
```
- **Status:** ✅ **INTEGRATED** - Good complement to CT logs
- **Rate Limit:** Anonymous users limited to 100 requests/day

---

## Working APIs (Tested & Approved for Potential Integration) 🟢

### 1. THC ip.thc.org API (Reverse DNS / Subdomain Lookup) ⭐ NEW
- **Endpoint (Subdomains):** `POST https://ip.thc.org/api/v1/lookup/subdomains`
- **Endpoint (Reverse DNS):** `POST https://ip.thc.org/api/v1/lookup`
- **Category:** Reverse DNS / Subdomain Discovery
- **Method:** POST (JSON body)
- **Response Format:** JSON
- **Authentication:** None required
- **CORS:** ✅ Yes - Full CORS headers (`access-control-allow-origin: *`)
- **Test Date:** December 20, 2025
- **Browser Test:** ✅ Confirmed CORS compliant from browser
- **Test Command (Subdomains):**
```bash
curl -L 'https://ip.thc.org/api/v1/lookup/subdomains' \
-H 'Content-Type: application/json' \
-H 'Accept: application/json' \
-d '{"domain": "cyfinoid.com", "limit": 50}'
```
- **Response Example:**
```json
{
  "comment": "Free Service!, Do not abuse",
  "processed_domain": "cyfinoid.com",
  "matching_records": 4,
  "domains": [
    {"domain": "cyfinoid.com", "last_seen_on": "2025-12-14"},
    {"domain": "fedistats.cyfinoid.com", "last_seen_on": "2025-11-18"},
    {"domain": "links.cyfinoid.com", "last_seen_on": "2025-12-13"},
    {"domain": "www.cyfinoid.com", "last_seen_on": "2025-12-14"}
  ],
  "next_page_state": ""
}
```
- **Test Command (Reverse DNS - IP to Domains):**
```bash
curl -L 'https://ip.thc.org/api/v1/lookup' \
-H 'Content-Type: application/json' \
-H 'Accept: application/json' \
-d '{"ip_address": "1.1.1.0/24", "limit": 10}'
```
- **Reverse DNS Response Example:**
```json
{
  "comment": "Free Service!, Do not abuse",
  "processed_ip_address": "1.1.1.0/24",
  "matching_records": 68479,
  "domains": [
    {"apex_domain": "example.com", "domain": "example.com", "country": "US", "asn": "13335", "organization": "CLOUDFLARENET"}
  ],
  "next_page_state": "..."
}
```
- **Integration Potential:** 🟢 **HIGH** - Excellent complement to CT log sources
- **Rate Limit:** ~0.5 requests/sec replenishment (~249 requests pool)
- **Features:**
  - Subdomain discovery from reverse DNS data
  - IP block to domain mapping (reverse DNS)
  - `last_seen_on` dates for freshness indication
  - Pagination support via `next_page_state`
  - Returns country, ASN, and organization data for reverse lookups
- **Documentation:** https://ip.thc.org/docs/API/subdomain-lookup
- **Notes:** 
  - Data source is different from CT logs - provides complementary subdomain intelligence from reverse DNS records
  - Could find subdomains not visible in certificate transparency logs
  - Response times ~1-2 seconds
  - Free service, community supported

### 2. Shodan InternetDB (IP Intelligence) ⭐ NEW
- **Endpoint:** `https://internetdb.shodan.io/{IP}`
- **Category:** IP Intelligence / Port Scanning / Vulnerability Detection
- **Method:** GET
- **Response Format:** JSON
- **Authentication:** None required
- **CORS:** ✅ Yes - Full CORS headers (`access-control-allow-origin: *`)
- **Test Date:** January 9, 2026
- **Browser Test:** ✅ Confirmed CORS compliant from browser
- **Test Command:**
```bash
curl -s "https://internetdb.shodan.io/8.8.8.8"
```
- **Response Example:**
```json
{
  "cpes": [],
  "hostnames": ["dns.google"],
  "ip": "8.8.8.8",
  "ports": [53, 443],
  "tags": [],
  "vulns": []
}
```
- **Full Response Example (with vulnerabilities):**
```json
{
  "cpes": ["cpe:/a:apache:http_server:2.4.41"],
  "hostnames": ["example.com", "www.example.com"],
  "ip": "93.184.216.34",
  "ports": [80, 443, 22, 21],
  "tags": ["cloud", "self-signed"],
  "vulns": ["CVE-2021-41773", "CVE-2021-42013"]
}
```
- **Integration Potential:** 🟢 **HIGH** - Excellent for enriching resolved IP addresses with port/vulnerability data
- **Rate Limit:** Generous, no documented limit for reasonable use
- **Features:**
  - Open ports detected on the IP
  - Reverse DNS hostnames
  - Known vulnerabilities (CVEs) associated with detected services
  - CPE identifiers (Common Platform Enumeration) for software/hardware
  - Tags (cloud provider, self-signed certs, etc.)
- **Documentation:** https://internetdb.shodan.io/
- **Notes:**
  - This is different from the main Shodan API which requires authentication
  - InternetDB is completely free with no API key required
  - Returns 404 for IPs with no data (handle gracefully)
  - Data is from Shodan's passive scanning, not real-time
  - Excellent for security posture assessment
  - Can identify exposed services and known vulnerabilities
- **Important:** This is NOT the same as `api.shodan.io` which requires auth. InternetDB is a separate free service.

### 3. Wayback Machine CDX API (Historical)
- **Endpoint:** `https://web.archive.org/cdx/search/cdx?url=*.{domain}&output=json&fl=original&collapse=urlkey`
- **Category:** Historical Domain/URL Data
- **Method:** GET
- **Response Format:** JSON array
- **Authentication:** None required
- **CORS:** No CORS headers detected
- **Test Command:**
```bash
curl -s "https://web.archive.org/cdx/search/cdx?url=*.cyfinoid.com&output=json&fl=original&collapse=urlkey" | head -30
```
- **Response Example:**
```json
[
  ["original"],
  ["http://cyfinoid.com/"],
  ["http://cyfinoid.com/app/"],
  ["http://blog.cyfinoid.com/"]
]
```
- **Integration Potential:** 🟡 **MEDIUM** - Historical subdomain discovery, CORS may be an issue
- **Notes:** Excellent for finding old/defunct subdomains, large datasets available

### 4. CommonCrawl Index API
- **Endpoint:** `https://index.commoncrawl.org/CC-MAIN-2024-10-index?url=*.{domain}&output=json`
- **Category:** Web Crawl Data / Subdomain Discovery
- **Method:** GET
- **Response Format:** JSON (newline-delimited)
- **Authentication:** None required
- **CORS:** Unknown
- **Test Command:**
```bash
curl -s "https://index.commoncrawl.org/CC-MAIN-2024-10-index?url=*.cyfinoid.com&output=json" | head -20
```
- **Response Example:**
```json
{"urlkey": "com,carbonconsole,blog)/robots.txt", "url": "http://blog.cyfinoid.com/robots.txt"}
```
- **Integration Potential:** 🟡 **MEDIUM** - Good for subdomain discovery, needs index selection logic
- **Notes:** Requires specifying crawl index (CC-MAIN-YYYY-WW), data is comprehensive but complex

---

## Rejected APIs (Tested & Not Suitable) ❌

### Authentication Required

#### 1. OTX AlienVault
- **Endpoint:** `https://otx.alienvault.com/api/v1/indicators/domain/{domain}/passive_dns`
- **Category:** Threat Intelligence / Passive DNS
- **Reason for Rejection:** ❌ Requires authentication
- **Test Date:** 2025-10-27
- **Response:** `{"detail": "Anonymous access to this endpoint is limited. Please authenticate."}`
- **Notes:** Previously integrated, removed due to auth requirement

#### 2. SecurityTrails
- **Endpoint:** `https://api.securitytrails.com/v1/domain/{domain}/subdomains`
- **Category:** Subdomain Enumeration
- **Reason for Rejection:** ❌ Requires API credentials
- **Test Date:** 2025-10-27
- **Response:** `Please check user credentials`

#### 3. Censys
- **Endpoint:** `https://search.censys.io/api/v2/hosts/search?q={domain}`
- **Category:** Internet-wide Scanning / Certificate Data
- **Reason for Rejection:** ❌ Requires API ID and secret
- **Test Date:** 2025-10-27
- **Response:** `{"code": 401, "status": "Unauthorized", "error": "You must authenticate with a valid API ID and secret."}`

#### 4. VirusTotal
- **Endpoint:** `https://www.virustotal.com/api/v3/domains/{domain}`
- **Category:** Security / Threat Intelligence
- **Reason for Rejection:** ❌ Requires X-Apikey header
- **Test Date:** 2025-10-27
- **Response:** `{"error": {"code": "AuthenticationRequiredError", "message": "X-Apikey header is missing"}}`

#### 5. Shodan Main API (NOT InternetDB)
- **Endpoint:** `https://api.shodan.io/dns/domain/{domain}`
- **Category:** Internet-wide Scanning / DNS
- **Reason for Rejection:** ❌ 401 Unauthorized
- **Test Date:** 2025-10-27
- **Response:** HTML 401 error page
- **Note:** The main Shodan API requires authentication. However, Shodan InternetDB (`https://internetdb.shodan.io/{IP}`) is a separate FREE service that is CORS-compliant and requires no API key. See "Working APIs" section for InternetDB documentation.

#### 6. FullHunt.io
- **Endpoint:** `https://fullhunt.io/api/v1/domain/{domain}/subdomains`
- **Category:** Attack Surface Management
- **Reason for Rejection:** ❌ Requires X-API-KEY header
- **Test Date:** 2025-10-27
- **Response:** `{"message":"Missing X-API-KEY header","status":400}`

#### 7. WhoisXMLAPI
- **Endpoint:** `https://www.whoisxmlapi.com/whoisserver/WhoisService`
- **Category:** WHOIS Data
- **Reason for Rejection:** ❌ Requires valid API key
- **Test Date:** 2025-10-27
- **Response:** `{"ErrorMessage": {"errorCode": "API_KEY_05", "msg": "ApiKey authenticate failed"}}`

#### 8. c99.nl Subdomainfinder
- **Endpoint:** `https://subdomainfinder.c99.nl/`
- **Category:** Subdomain Enumeration
- **Reason for Rejection:** ❌ Requires paid API key purchase
- **Test Date:** 2025-10-27
- **Response:** ASCII art with "Purchase an API key at https://api.c99.nl/"

#### 9. DNSExit
- **Endpoint:** `https://dnsexit.com/dns/dns-api/`
- **Category:** DNS Management API
- **Reason for Rejection:** ❌ Requires API key + Not a query API
- **Test Date:** 2025-10-27
- **CORS:** No CORS headers
- **Response:** Returns HTML documentation page
- **Notes:** This is a DNS management API (for creating/updating DNS records), not a query API for domain intelligence. Requires account and API key. Not suitable for subdomain discovery.
- **Reference:** [DNSExit DNS API Documentation](https://dnsexit.com/dns/dns-api/?action=QUERY&pattern=example.com&type=A)

### Service Not Available / Endpoint Issues

#### 10. DNSDumpster API
- **Endpoint:** `https://api.dnsdumpster.com/`
- **Category:** Subdomain Enumeration
- **Reason for Rejection:** ❌ API endpoint returns 404
- **Test Date:** 2025-10-27
- **Response:** `HTTP/1.1 404 NOT FOUND`
- **Notes:** Web interface exists but no public API

#### 11. Google Transparency Report
- **Endpoint:** `https://transparencyreport.google.com/transparencyreport/api/v3/httpsreport/ct/certsearch`
- **Category:** Certificate Transparency
- **Reason for Rejection:** ❌ 404 Not Found
- **Test Date:** 2025-10-27
- **Response:** Google 404 error page
- **Notes:** API endpoint may have changed or doesn't exist publicly

#### 12. DNS.coffee
- **Endpoint (Incorrect):** `https://dns.coffee/api/lookup/{domain}` - 404
- **Endpoint (Correct):** `https://dns.coffee/api/domains/{domain}` - Works!
- **Category:** Historical DNS / Nameserver Intelligence
- **Reason for Rejection:** ❌ No CORS headers - blocks cross-origin requests
- **Test Date:** 2025-10-27
- **Response:** Returns JSON with current and historical nameservers, zone info
- **Rate Limit:** 11 requests per minute (x-ratelimit-limit header)
- **Test Command:**
```bash
curl -s "https://dns.coffee/api/domains/cyfinoid.com"
```
- **Response Example:**
```json
{
  "data": {
    "type": "domain",
    "name": "cyfinoid.com",
    "nameservers": [
      {"name": "chuck.ns.cloudflare.com", "firstseen": "2021-08-04T00:00:00Z"}
    ],
    "archive_nameservers": [
      {"name": "ns51.domaincontrol.com", "firstseen": "2018-12-18T00:00:00Z", "lastseen": "2021-08-03T00:00:00Z"}
    ]
  }
}
```
- **Notes:** API works from server-side but has no CORS headers. Provides excellent historical nameserver data. Not suitable for client-side browser integration due to CORS restriction.
- **Reference:** [DNS.coffee API example](https://dns.coffee/api/domains/anantshri.info)

#### 13. BGPView.io
- **Endpoint (For DNS):** `https://api.bgpview.io/dns/{domain}` - ❌ 404 Not Found
- **Endpoint (For ASN/IP):** `https://api.bgpview.io/ip/{ip}` and `https://api.bgpview.io/asn/{asn}` - ✅ Works from curl
- **Category:** BGP Routing / ASN / IP Intelligence
- **Reason for Rejection:** ❌ **CORS Blocked** - No 'Access-Control-Allow-Origin' header
- **Test Date:** 2025-10-27
- **Browser Test:** CORS blocked - `Access to fetch has been blocked by CORS policy`
- **curl Test:** Works perfectly (returns excellent structured ASN data)
- **Authentication:** Not required
- **Response Format:** JSON
- **Test Commands:**
```bash
curl -s "https://api.bgpview.io/ip/8.8.8.8"
curl -s "https://api.bgpview.io/asn/15169"
```
- **Response Example:**
```json
{
  "status": "ok",
  "data": {
    "ip": "8.8.8.8",
    "ptr_record": "dns.google",
    "prefixes": [{
      "prefix": "8.8.8.0/24",
      "asn": {
        "asn": 15169,
        "name": "GOOGLE",
        "description": "Google LLC",
        "country_code": "US"
      }
    }]
  }
}
```
- **Notes:** BGPView provides the best structured ASN data (clean numeric ASN, standardized names, full legal descriptions) but is blocked by CORS for browser use. Kept in codebase as last fallback provider for potential server-side use or if CORS headers are added in future. Would be excellent for server-side deployments.
- **Documentation:** [BGPView API Docs](https://bgpview.docs.apiary.io/)

#### 14. RiskIQ (Microsoft Defender)
- **Endpoint:** `https://api.riskiq.net/pt/v2/pdns/keyword`
- **Category:** Passive DNS
- **Reason for Rejection:** ❌ Connection timeout
- **Test Date:** 2025-10-27
- **Notes:** Service likely requires authentication or is unavailable

#### 15. AnubisDB
- **Endpoint:** `https://jldc.me/anubis/subdomains/{domain}`
- **Category:** Subdomain Enumeration
- **Reason for Rejection:** ❌ No response / empty result
- **Test Date:** 2025-10-27
- **Notes:** Service may be offline or endpoint changed

#### 16. MerkleMap
- **Endpoint:** `https://api.merklemap.com/search?domain={domain}`
- **Category:** Certificate Transparency / Subdomain Discovery
- **Reason for Rejection:** ❌ 404 Not Found
- **Test Date:** 2025-10-27
- **CORS:** Has CORS headers (access-control-allow-origin: *)
- **Notes:** Endpoint returns 404, may have been deprecated or changed

#### 17. Pentest-Tools.com
- **Endpoint:** `https://pentest-tools.com/api/subdomain-finder?domain={domain}`
- **Category:** Subdomain Enumeration
- **Reason for Rejection:** ❌ 404 - Page not found
- **Test Date:** 2025-10-27
- **CORS:** Has CORS headers (access-control-allow-origin: *)
- **Response:** `{"error": true, "statusCode": 404, "statusMessage": "Page not found"}`
- **Notes:** API endpoint doesn't exist, service requires authentication via web interface

#### 18. RapidDNS.io
- **Endpoint:** `https://rapiddns.io/subdomain/{domain}?full=1`
- **Category:** Subdomain Enumeration
- **Reason for Rejection:** ❌ Returns HTML page, not JSON API
- **Test Date:** 2025-10-27
- **CORS:** No CORS headers
- **Response:** HTML webpage
- **Notes:** This is a web scraping target, not an API. Returns full HTML page requiring parsing. Not suitable for client-side integration.

#### 19. Google Search
- **Endpoint:** `https://www.google.com/search?q=site:{domain}`
- **Category:** Search Engine / Site Enumeration
- **Reason for Rejection:** ❌ Returns HTML + JavaScript challenge, not API
- **Test Date:** 2025-10-27
- **Response:** HTML page with bot detection
- **Notes:** Google Search is not an API and returns HTML pages with anti-bot protection. Would require scraping and violates TOS.

#### 20. Bing Search
- **Endpoint:** `https://www.bing.com/search?q=site:{domain}`
- **Category:** Search Engine / Site Enumeration
- **Reason for Rejection:** ❌ Returns HTML + CAPTCHA challenge, not API
- **Test Date:** 2025-10-27
- **Response:** HTML page with Cloudflare Turnstile CAPTCHA
- **Notes:** Bing Search is not an API and returns HTML pages with CAPTCHA protection. Would require scraping and violates TOS.

### CORS Blocked

#### 21. BGPView.io
- **Endpoint:** `https://api.bgpview.io/ip/{ip}`
- **Category:** BGP / ASN Intelligence
- **Reason for Rejection:** ❌ No CORS headers - blocks cross-origin requests
- **Test Date:** 2025-10-27
- **Browser Test:** Confirmed CORS blocked from origin 'null'
- **Error:** `Access to fetch has been blocked by CORS policy: No 'Access-Control-Allow-Origin' header is present`
- **curl Test:** Works excellently (best structured ASN data available)
- **Notes:** Despite being CORS-blocked, BGPView is kept in the code as a fallback provider (last in chain) for potential server-side use. Provides superior ASN data structure compared to working alternatives. If BGPView adds CORS headers in the future, it would become the best ASN source.
- **Server-Side Use:** Highly recommended for Node.js/server deployments
- **Reference:** [BGPView API Docs](https://bgpview.docs.apiary.io/)

#### 22. DNS.coffee
- **Endpoint:** `https://dns.coffee/api/domains/{domain}`
- **Category:** Historical DNS / Nameserver Intelligence
- **Reason for Rejection:** ❌ No CORS headers - blocks cross-origin requests
- **Test Date:** 2025-10-27
- **curl Test:** Works perfectly (returns JSON with nameserver data)
- **CORS Test:** No access-control-allow-origin headers
- **Notes:** Provides valuable historical nameserver data and zone information with rate limiting (11 req/min). Works from server-side but blocks browser requests. Would be excellent for server-side integration but not suitable for client-side app.
- **Reference:** [DNS.coffee API documentation example](https://dns.coffee/api/domains/anantshri.info)

#### 23. URLScan.io (Browser Test Confirmed)
- **Endpoint:** `https://urlscan.io/api/v1/search/?q=domain:{domain}`
- **Category:** Security/Threat Intelligence & Subdomain Discovery
- **Reason for Rejection:** ❌ No CORS headers - blocks cross-origin requests
- **Test Date:** 2025-10-27
- **Browser Test:** Confirmed CORS blocked from origin 'null'
- **Error:** `Access to fetch has been blocked by CORS policy: No 'Access-Control-Allow-Origin' header is present`
- **curl Test:** Works fine (returns JSON with subdomain data)
- **Notes:** API works from server-side (curl) but blocks browser requests. Returns HTTP 200 but browser blocks response. Good data available (scan results with subdomains) but not suitable for client-side integration.

### Cloudflare Protected / JavaScript Required

#### 24. ViewDNS.info
- **Endpoint:** `https://viewdns.info/reverseip/?host={domain}&t=1`
- **Category:** Reverse IP Lookup
- **Reason for Rejection:** ❌ Cloudflare JavaScript challenge required
- **Test Date:** 2025-10-27
- **Notes:** Requires browser with JavaScript enabled, not suitable for API integration

#### 25. DNS History
- **Endpoint:** `https://dnshistory.org/api/domain/{domain}`
- **Category:** Historical DNS Records
- **Reason for Rejection:** ❌ Cloudflare managed challenge
- **Test Date:** 2025-10-27
- **Notes:** Protected by Cloudflare, requires JavaScript challenge completion

### Protocol Limitations

#### 26. RDAP (IANA)
- **Endpoint:** `https://rdap.iana.org/domain/{domain}`
- **Category:** WHOIS / Domain Registration
- **Reason for Rejection:** ❌ Inconsistent results, RDAP bootstrap issues
- **Test Date:** 2025-10-27
- **Response:** `{"errorCode":404,"title":"Not Found","description":["Domain not found"]}`
- **Notes:** RDAP requires correct server selection per TLD, complex implementation

---

## API Testing Methodology

### Test Criteria
1. **Authentication Test:** Verify no API key/auth header required
2. **CORS Test:** Check for `Access-Control-Allow-Origin` headers
3. **Response Format:** Confirm JSON output with useful data
4. **Rate Limiting:** Check for rate limit information
5. **Reliability:** Test response time and consistency

### Standard Test Commands

**Basic Connectivity:**
```bash
curl -s "API_ENDPOINT" | head -50
```

**Check CORS Headers:**
```bash
curl -s -I "API_ENDPOINT" | grep -i "access-control"
```

**Full Headers:**
```bash
curl -s -I "API_ENDPOINT"
```

---

## Recommendations for Future Integration

### High Priority 🟢
1. **THC ip.thc.org API** - CORS compliant, provides reverse DNS subdomain data that complements CT logs. Ready for integration.
2. **Shodan InternetDB** - CORS compliant, provides port/vulnerability/hostname data for resolved IPs. No API key required. Excellent for security posture assessment.

### Medium Priority 🟡
1. **Wayback Machine CDX** - Excellent for historical subdomains, needs CORS proxy or workaround
2. **CommonCrawl** - Comprehensive but complex, requires crawl index management

### Low Priority 🔴
All other tested APIs either require authentication, are CORS-blocked, or have technical limitations

### Tested but Rejected 🚫
- **URLScan.io** - CORS blocked (browser test confirmed)
- All authentication-required APIs
- Cloudflare-protected services

---

## Current Integration Strategy

### Three-Source Approach
Our current implementation uses three complementary sources:

**Subdomain Discovery:**
1. **crt.sh** - Broad CT log coverage, historical data
2. **SSLMate CT Search** - Recent certificate issuances, clean API
3. **HackerTarget** - Active subdomain enumeration, DNS-based

**ASN/Geolocation (with fallbacks):**
- **ipinfo.io** - Primary ASN/geolocation provider
- **ip-api.com** - Fallback ASN provider
- **ipapi.co** - Secondary fallback

This combination provides:
- ✅ Certificate Transparency coverage (past and present)
- ✅ Active DNS resolution data
- ✅ ASN and geolocation data with fallback redundancy
- ✅ No authentication required (all sources)
- ✅ CORS compliant for browser use

### Why These Three?
- **Complementary Data:** Each provides unique subdomain discovery intelligence
- **No Auth Barrier:** All work without API keys
- **Client-Side Friendly:** All CORS compliant for browser use
- **Proven Reliability:** Tested extensively in production

---

## Notes

- APIs without CORS headers may work if the service doesn't explicitly block cross-origin requests
- Some APIs (like HackerTarget) have rate limits for anonymous users but are generous enough for typical use
- Historical/archived data sources (Wayback, CommonCrawl) could be valuable but require CORS workarounds
- Most comprehensive security platforms (Shodan main API, VirusTotal, SecurityTrails) require paid API access (note: Shodan InternetDB is a free exception - see Working APIs)
- Certificate Transparency remains the most reliable source for subdomain discovery without authentication

---

## Threat Intelligence APIs (Tested December 2024)

### DNS-Based Blocklists (✅ Viable - No CORS Issues)

DNS-based blocklists can be queried via DNS over HTTPS (DoH), which we already use. These work client-side without CORS issues:

#### 1. Spamhaus DBL (Domain Block List)
- **Query Format:** `{domain}.dbl.spamhaus.org` (TXT record)
- **Category:** Domain Reputation / Spam Detection
- **Method:** DNS TXT query via DoH
- **Authentication:** None required
- **CORS:** ✅ Works via DoH (no CORS issues)
- **Test Command:**
```bash
dig TXT example.com.dbl.spamhaus.org
# Or via DoH: https://dns.google/resolve?name=example.com.dbl.spamhaus.org&type=TXT
```
- **Response Codes:**
  - `127.0.1.2` = Domain is in blocklist
  - `127.0.1.4` = Domain is in blocklist (phishing)
  - `127.0.1.5` = Domain is in blocklist (malware)
  - `127.0.1.6` = Domain is in blocklist (botnet C&C)
  - No response = Domain is clean
- **Status:** ✅ **VIABLE** - Can be integrated via existing DoH infrastructure
- **Notes:** Returns IP codes in TXT record, not JSON. Requires parsing response.

#### 2. Spamhaus ZEN (IP Block List)
- **Query Format:** `{reversed-ip}.zen.spamhaus.org` (TXT record)
- **Category:** IP Reputation / Spam Detection
- **Method:** DNS TXT query via DoH
- **Authentication:** None required
- **CORS:** ✅ Works via DoH (no CORS issues)
- **Test Command:**
```bash
# For IP 8.8.8.8, reverse it: 8.8.8.8 -> 8.8.8.8.zen.spamhaus.org
dig TXT 8.8.8.8.zen.spamhaus.org
```
- **Response Codes:**
  - `127.0.0.2` = IP is in SBL (Spamhaus Block List)
  - `127.0.0.3` = IP is in CSS (Spamhaus CSS)
  - `127.0.0.4` = IP is in XBL (Exploits Block List)
  - `127.0.0.9` = IP is in PBL (Policy Block List)
  - No response = IP is clean
- **Status:** ✅ **VIABLE** - Can be integrated via existing DoH infrastructure

#### 3. SURBL (Spam URI Realtime Blocklist)
- **Query Format:** `{domain}.multi.surbl.org` (A record)
- **Category:** Domain Reputation / Spam Detection
- **Method:** DNS A query via DoH
- **Authentication:** None required
- **CORS:** ✅ Works via DoH (no CORS issues)
- **Test Command:**
```bash
dig A example.com.multi.surbl.org
```
- **Response:** Returns IP address if domain is listed, NXDOMAIN if clean
- **Status:** ✅ **VIABLE** - Can be integrated via existing DoH infrastructure

#### 4. URIBL (URI Blacklist)
- **Query Format:** `{domain}.black.uribl.com` (A record)
- **Category:** Domain Reputation / Spam Detection
- **Method:** DNS A query via DoH
- **Authentication:** None required
- **CORS:** ✅ Works via DoH (no CORS issues)
- **Test Command:**
```bash
dig A example.com.black.uribl.com
```
- **Response:** Returns `127.0.0.2` if domain is blacklisted, NXDOMAIN if clean
- **Status:** ✅ **VIABLE** - Can be integrated via existing DoH infrastructure

### JSON-Based Threat Intelligence APIs (❌ CORS Blocked)

#### 1. isMalicious API
- **Endpoint:** `https://ismalicious.com/api/check?term={domain|ip}`
- **Category:** Threat Intelligence / Malware Detection
- **Reason for Rejection:** ❌ Requires API key authentication
- **Test Date:** 2024-12-04
- **Response:** Requires authentication header
- **Notes:** Documentation states "Any request that doesn't include an API key will return an error"

#### 2. checkphish.ai API
- **Endpoint:** `https://checkphish.ai/api/neo/scan`
- **Category:** Phishing Detection
- **Reason for Rejection:** ❌ CORS blocked - Redirect not allowed for preflight request
- **Test Date:** 2024-12-04
- **Browser Test:** Confirmed CORS blocked from origin 'http://localhost:8000'
- **Error:** `Access to fetch has been blocked by CORS policy: Response to preflight request doesn't pass access control check: Redirect is not allowed for a preflight request`

#### 3. IPQualityScore
- **Endpoint:** `https://ipqualityscore.com/api/json/url/test/{domain}`
- **Category:** URL/Domain Reputation
- **Reason for Rejection:** ❌ CORS blocked - No 'Access-Control-Allow-Origin' header
- **Test Date:** 2024-12-04
- **Browser Test:** Confirmed CORS blocked
- **Error:** `Access to fetch has been blocked by CORS policy: No 'Access-Control-Allow-Origin' header is present on the requested resource`
- **Notes:** May also require API key for full functionality

#### 4. AbuseIPDB API
- **Endpoint:** `https://api.abuseipdb.com/api/v2/check?ipAddress={ip}&maxAgeInDays=90`
- **Category:** IP Reputation / Abuse Detection
- **Reason for Rejection:** ❌ CORS blocked + Requires API key
- **Test Date:** 2024-12-04
- **Browser Test:** Confirmed CORS blocked
- **Error:** `Access to fetch has been blocked by CORS policy: Response to preflight request doesn't pass access control check: No 'Access-Control-Allow-Origin' header is present`
- **Notes:** Free tier available (1,000 requests/day) but requires API key and is CORS-blocked

## On-Device AI (Issues #15/#18) - no external API calls

- **Engines:** Chrome built-in AI (Summarizer API / Prompt API, on-device Gemini Nano) with two portable fallbacks: WebLLM (MLC/WebGPU) and — new on the chat page — transformers.js (onnxruntime-web/WebGPU). **Marked experimental (still under development).**
- **Data flow:** ALL inference runs in the browser. Analysis data is never sent to any AI provider. No API keys.
- **External fetches (user-initiated, one-time):**
  - Chrome built-in AI: Chrome itself downloads Gemini Nano to the browser profile (browser-managed, outside this app's code). Hardware-gated by Chrome; `availability()` may legitimately return `unavailable`.
  - WebLLM path: the runtime bundle is vendored at `js/vendor/web-llm.esm.js` (lazy-loaded only on user click); model weights (default SmolLM2-360M-Instruct, ~210 MB) are fetched once from `huggingface.co` / `cdn.jsdelivr.net` and stored in the site's origin cache. Hosts are excluded from the service worker cache (`sw.js` AI_MODEL_HOSTS).
  - transformers.js path (chat page, experimental): the runtime is loaded from `cdn.jsdelivr.net` (pinned `@huggingface/transformers@4.3.2`, sources: jsdelivr `+esm` → `esm.sh` → raw `dist/transformers.web.js`, `ACAO: *` verified on jsdelivr 2026-12-10); its WebGPU wasm binaries also come from jsdelivr (bundled by the runtime itself, same AI_MODEL_HOSTS bypass). No vendored copy on purpose: the runtime always fetches wasm from the CDN, so vendoring only the JS would not remove the network dependency.
- **Chat page model catalog (verified via HF API 2026-12-10):**
  | Model (UI) | Hugging Face repo | dtype | Download | Why this repo |
  |---|---|---|---|---|
  | MiniCPM5 1B (default) | `Mike0021/MiniCPM5-1B-ONNX-Web` | `q4` | ~0.9 GB | Community transformers.js build (`onnx/model_q4.onnx`, `transformers.js_config: dtype q4`); `model_type: llama` so no custom class is needed. The official `openbmb/MiniCPM5-1B` has no browser build; `mlc-ai` ships only MiniCPM5-2B (no 1B). Community build - 61 downloads, no validation report - hence the experimental marking. |
  | Spark-X2.6 1.7B | `mohdmahmodi/Spark-X2.6-1.7B-ONNX-WebGPU` | `q4f16` (falls back `q4` without `shader-f16`) | ~1.2 GB | Validated ONNX/WebGPU build (GSM8K 72.7% = official INT4; BFCL 52.5%); repo README documents transformers.js 4.3 usage directly. KV-cache grows per step under transformers.js (slower at very long contexts - irrelevant for the capped digest/agent loop). |
  | SmolLM2 360M (sub-500M) | `HuggingFaceTB/SmolLM2-360M-Instruct` (official `onnx/` folder on main) | `q4f16` (falls back `q4`) | ~270 MB | Official transformers.js-ecosystem build from HuggingFaceTB. |
  - Rejected for the catalog: `XHToken/Spark-X2.6-1.7B` (upstream safetensors, no ONNX/MLC browser build), `openbmb/MiniCPM5-1B` (no browser build), `mlc-ai/MiniCPM5-2B` (WebLLM-only runtime, kept out of the chat page to avoid shipping two portable runtimes' catalogs), `Reza2kn/MiniCPM5-1B-ONNX-Web` (fp32, ~2 GB, exported without KV cache).
- **Model cache detection:** transformers.js keeps weights in the Cache API store `transformers-cache` (name verified in the 4.3.2 bundle); `AIAnalyzer.getTJSCachedRepos()` scans cache keys by repo path so the chat page can auto-load an already-downloaded model without a click.
- **Privacy note:** all three paths are opt-in, button-driven (cached models auto-load silently - no network request happens for a cache hit), and documented in `about.html` (Privacy & Security section).
- **Integration date:** 2026-12-03 (Chrome/WebLLM) · 2026-12-10 (transformers.js chat page, experimental)

## Contributing


When testing new API sources, please document:
1. Full API endpoint with example
2. Test commands used
3. Response format and example
4. CORS status (check headers)
5. Authentication requirements
6. Rate limiting information
7. Decision rationale (accept/reject)

Test against multiple domains to ensure consistency before recommending integration.

