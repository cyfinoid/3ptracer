# AI Agent Instructions for 3rd Party Tracer

This document contains recurring instructions, patterns, and best practices for maintaining the 3rd Party Tracer project.

## Core Principles

### 1. Client-Side Only Architecture
- **NEVER** add server-side code or dependencies
- All functionality must run entirely in the browser
- Use DNS over HTTPS (DoH) for DNS queries
- No backend APIs, no data collection, no external service dependencies
- Keep the tool privacy-focused and standalone
- **`file://` must stay fully functional** (verified 2026-12-10 in Chrome: scans, storage, exports, AI chat with cached models all work from a plain local copy): pages must not require a service worker, must not use protocol-relative (`//cdn/…`) local assets, and must degrade gracefully where a browser denies Cache API/IndexedDB under `file://` (in-memory / uncached fallbacks)

### 2. Excluded Directories
- Always work in the root project files only

### 3. File Organization
```
Root Project Files (MODIFY THESE):
├── index.html
├── about.html
├── css/style.css
├── js/
│   ├── logger.js
│   ├── app.js
│   ├── dns-analyzer.js
│   ├── service-detection-engine.js
│   ├── data-processor.js
│   ├── ui-renderer.js
│   ├── analysis-controller.js
│   ├── export-manager.js
│   └── theme-toggle.js
├── CHANGELOG.md
└── .github/workflows/deploy.yml

Do NOT Modify:
└── logs/ (historical data)
```

## Release Process

### When Creating a New Release

**Follow these steps in order:**

#### Step 1: Update CHANGELOG.md
1. Move all `[Unreleased]` changes to a new version section
2. Format: `## [X.Y.Z] - YYYY-MM-DD`
3. Use semantic versioning:
   - MAJOR: Breaking changes
   - MINOR: New features, backward compatible
   - PATCH: Bug fixes, optimizations
4. Keep an empty `[Unreleased]` section at the top

Example:
```markdown
## [Unreleased]

## [1.0.2] - 2025-10-27

### Added
- New feature here

### Fixed
- Bug fix here
```

#### Step 2: Update Cache Busting Versions

**Update version parameter in all these locations:**

**File: `index.html`**
- `<link rel="stylesheet" href="css/style.css?v=X.Y.Z">`
- `<script src="js/logger.js?v=X.Y.Z">`
- `<script src="js/export-manager.js?v=X.Y.Z">`
- `<script src="js/dns-analyzer.js?v=X.Y.Z">`
- `<script src="js/service-detection-engine.js?v=X.Y.Z">`
- `<script src="js/data-processor.js?v=X.Y.Z">`
- `<script src="js/ui-renderer.js?v=X.Y.Z">`
- `<script src="js/analysis-controller.js?v=X.Y.Z">`
- `<script src="js/app.js?v=X.Y.Z">`
- `<script src="js/theme-toggle.js?v=X.Y.Z">`

**File: `about.html`**
- `<link rel="stylesheet" href="css/style.css?v=X.Y.Z">`
- `<script src="js/theme-toggle.js?v=X.Y.Z">`

#### Step 3: Verify All Versions Updated
Run this check:
```bash
grep -r "?v=1\.0\." --include="*.html" .
```
All results should show the NEW version number.

#### Step 4: Update GitHub Actions (if JS files changed)
**File: `.github/workflows/deploy.yml`**

If you added or removed JavaScript files, update:
1. The file copy section (around line 75-85)
2. The verification section (around line 108-122)
3. The deployment summary file count (around line 182)

Example from v1.0.2:
```yaml
# JavaScript files
cp js/logger.js _site/js/
cp js/app.js _site/js/
# ... (8 JS files total, removed service-registry.js and subdomain-registry.js)
echo "✅ Copied 8 JavaScript files"
```

## Recurring Instructions & Patterns

### Code Optimization
When asked to optimize or clean up code:
1. Read through all relevant files systematically
2. Use `grep` to find function definitions and usage
3. Cross-reference to identify unused code
4. Check for duplicate functions
5. Look for dead code (functions that are never called)
6. Remove unused files and their references in HTML
7. Update deployment workflow if files are removed
8. Document all changes in CHANGELOG.md

**Common optimization targets:**
- Unused JavaScript classes/functions
- Duplicate function definitions
- Unused CSS selectors
- Redundant logic
- Console logging (implement conditional logging with debug mode)

### Security Reviews
When reviewing for security issues:
1. **Domain Confusion Vulnerabilities**: Use `isDomainOrSubdomain()` helper instead of `.includes()` for domain checks
2. **Input Validation**: Always validate and sanitize user inputs
3. **XSS Prevention**: Use proper DOM manipulation (avoid innerHTML with user data)
4. **CORS**: Ensure all external API calls respect CORS policies
5. **Client-Side Security**: No sensitive data storage, no API keys in code

**Pattern to fix domain confusion:**
```javascript
// ❌ VULNERABLE
if (target.includes('amazonaws.com')) { ... }

// ✅ SECURE
if (this.isDomainOrSubdomain(target, 'amazonaws.com')) { ... }
```

### Dark Mode Styling
When fixing dark mode issues:
1. Check for hardcoded colors (hex values instead of CSS variables)
2. Ensure both light and dark mode overrides exist
3. **Always test visual elements in both themes**
4. Common issues: white backgrounds in dark mode, poor contrast, dull text colors

**Standard color replacement patterns:**
```css
/* Replace hardcoded colors with CSS variables */
color: #495057;  →  color: var(--text-color);
color: #6c757d;  →  color: var(--text-secondary);
background: #f8f9fa;  →  background: var(--bg-tertiary);
border: 1px solid #e9ecef;  →  border: 1px solid var(--border-color);
background: white;  →  background: var(--card-bg);
```

**Dark mode pattern with light mode override:**
```css
.element {
    color: var(--text-color);  /* Uses theme variable (dark mode default) */
    background: rgba(255, 193, 7, 0.1);  /* Dark mode background */
}

[data-theme="light"] .element {
    background: rgba(255, 255, 255, 0.7);  /* Light mode override */
}
```

**Common elements that need dark mode fixes:**
- Tables (background, borders, text colors)
- Cards and containers
- Disclaimer/warning boxes
- Distribution and sovereignty sections
- Any element with white or light gray backgrounds

### PDF Export Optimization
When optimizing PDF exports:
1. **NEVER remove data** - Keep all information, just optimize layout
2. **Focus on space management**, not data reduction:
   - Reduce margins and padding
   - Optimize column widths
   - Use compact table layouts
   - Adjust spacing between sections
3. **Font size guidelines**:
   - Don't reduce fonts too much
   - Minimum 7.5pt for dense data tables
   - 8pt for standard tables
   - Keep headings readable (10-12pt)
4. **Data consistency**:
   - Ensure PDF shows same data as UI
   - Verify XLSX export matches PDF and UI
   - Test "Subdomains," "Services," and "Interesting Findings" sections
5. **Common issues**:
   - Missing sections (check all sections are exported)
   - Mismatched data between UI and exports
   - Services missing subdomain associations
   - Interesting findings using wrong data source

### API Integration & CORS Testing
When evaluating new APIs:
1. **Selection Criteria** (ALL must be met):
   - ✅ No API keys required (client-side compatible)
   - ✅ CORS compliant (proper headers)
   - ✅ Focus on domain/subdomain intelligence
   - ✅ Reliable and available

2. **CORS Testing Process**:
   - Never assume an API is CORS-compliant
   - Create test HTML file in `mdfiles/` (e.g., `test_apiname.html`)
   - Test actual fetch requests in browser (not just documentation)
   - Check for `Access-Control-Allow-Origin` errors in console

3. **Documentation**:
   - Document ALL attempted APIs in `API_SOURCES.md`
   - Include APIs that were rejected
   - Document rejection reasons (CORS blocked, requires auth, etc.)
   - Keep current integration strategy updated

**Example test pattern:**
```javascript
// In mdfiles/test_apiname.html
async function testAPI() {
    try {
        const response = await fetch('https://api.example.com/endpoint');
        const data = await response.json();
        console.log('✅ CORS compliant:', data);
    } catch (error) {
        console.log('❌ CORS blocked:', error);
    }
}
```

### Data Consistency & Source Tracking
When working with data flow:
1. **Source Attribution**:
   - Always track where subdomains were discovered (crt.sh, HackerTarget, etc.)
   - Ensure source info flows through entire pipeline
   - Check both immediate processing and batch processing flows
   - Verify source appears in UI, PDF, and XLSX

2. **Data Flow Verification**:
   - Trace data from discovery → processing → display → export
   - Check for "undefined" or "Unknown" values
   - Verify data structures match between modules
   - Test both `source` (string) and `sources` (array) formats

3. **Common Issues**:
   - Source information lost in processing queue
   - Data mismatch between UI and exports
   - Missing fields in historical records
   - Incorrect data passed between AnalysisController and ExportManager

### Link Styling Patterns
For subdomain and external links:
1. **No distinction between visited/unvisited**:
   - Use same color for both states
   - Prefer `var(--accent-blue)` for consistency

2. **Hover effects**:
   - Use opacity changes instead of color changes
   - Standard: `opacity: 0.8` on hover, `0.6` on active

**Standard link pattern:**
```css
.subdomain-link {
    color: var(--accent-blue);
    text-decoration: underline;
    transition: opacity 0.2s ease;
}

.subdomain-link:visited {
    color: var(--accent-blue);  /* Same as unvisited */
}

.subdomain-link:hover {
    opacity: 0.8;
}

.subdomain-link:active {
    opacity: 0.6;
}
```

### Linter Checks
After making changes:
```bash
# Always run linter checks on modified files
read_lints(["/path/to/modified/file.js"])
```

Fix all linter errors before considering the task complete.

### CHANGELOG Guidelines
Every change should be documented in CHANGELOG.md under appropriate category:
- **Added**: New features, new files
- **Changed**: Changes to existing functionality
- **Deprecated**: Soon-to-be removed features
- **Removed**: Removed features, deleted files
- **Fixed**: Bug fixes
- **Security**: Security vulnerability fixes
- **Optimizations**: Performance improvements, code cleanup

Use clear, user-friendly language. Include specifics.

**Important:** Do NOT add changelog entries for:
- Debug/development issues found and fixed before release (bugs introduced during development)
- Internal refactoring that doesn't affect users
- Test iterations or experimental changes that were reverted
- Issues discovered during pre-release testing that users never experienced

Only document changes that affect the PUBLIC release. If a bug was introduced and fixed during the same development cycle before release, it never existed from the user's perspective.

## Common Command Patterns

### Finding Unused Code
```bash
# Find function definition
grep -r "function functionName" js/

# Find function usage
grep -r "functionName(" js/

# Find class instantiation
grep -r "new ClassName" js/
```

### Checking for Domain Issues
```bash
# Find potential domain confusion vulnerabilities
grep -r "\.includes\(['\"].*\.com" js/

# Find domain checks that need fixing
grep -r "\.includes\(['\"][a-z0-9\-]+\.[a-z]+" js/
```

### Finding Dark Mode Color Issues
```bash
# Find hardcoded colors that might need CSS variables
grep -r "#495057" css/
grep -r "#6c757d" css/
grep -r "#f8f9fa" css/
grep -r "#e9ecef" css/
grep -r "background: white" css/
grep -r "background: #fff" css/

# Find elements without light mode overrides
grep -r "\.element {" css/ | grep -v "\[data-theme=\"light\"\]"
```

### Checking Data Flow and Source Tracking
```bash
# Find where source information is set/used
grep -r "\.source\s*=" js/
grep -r "\.sources\s*=" js/
grep -r "discoveredSubdomains\.get" js/

# Check for undefined values in UI
grep -r "undefined" js/ui-renderer.js
grep -r "Unknown" js/ui-renderer.js
```

### Version Verification
```bash
# Check all version strings
grep -r "?v=1\.0\." --include="*.html" .

# Should return consistent version across all files
```

## Code Style & Conventions

### JavaScript
- Use ES6+ features (classes, arrow functions, async/await)
- Descriptive variable and function names
- Always handle errors with try-catch
- Use `window.logger` for debug logging
- Add JSDoc comments for complex functions

### CSS
- Use CSS variables for theme-aware colors
- Mobile-first responsive design
- Group related styles together
- Comment major sections

### HTML
- Semantic HTML5 elements
- Accessible (ARIA labels where needed)
- Include cache-busting versions on all assets

## Testing Checklist

Before considering a task complete:
- [ ] All linter errors resolved
- [ ] Both light and dark modes tested (if UI changes)
  - [ ] Check tables, cards, and containers
  - [ ] Verify text colors are readable in both themes
  - [ ] Check disclaimer boxes and alerts
  - [ ] Test sovereignty and distribution sections
- [ ] Data consistency verified (if data changes):
  - [ ] UI displays correct data
  - [ ] PDF export matches UI
  - [ ] XLSX export matches UI and PDF
  - [ ] No "undefined" or "Unknown" values (unless truly unknown)
  - [ ] Source attribution present in historical records
- [ ] Cache-busting versions updated (if release)
- [ ] CHANGELOG.md updated with all changes
- [ ] GitHub Actions workflow updated (if file structure changed)
- [ ] No hardcoded sensitive data
- [ ] Client-side only (no server dependencies, no API keys)
- [ ] **logs/ folder completely untouched**
- [ ] API integration tested in browser (if new APIs):
  - [ ] CORS compliance verified with test HTML
  - [ ] Results documented in API_SOURCES.md

## Workflow Integration

### GitHub Actions Deploy Workflow
The deployment happens via `.github/workflows/deploy.yml` and triggers on:
1. Manual dispatch
2. Release published

The workflow:
1. Checks out the repository
2. Copies files to `_site/` directory
3. Verifies all required files exist
4. Deploys to GitHub Pages

If you modify the file structure, update:
- File copy commands
- File verification list
- File count in deployment summary

## Quick Reference: Recent Optimizations

### v1.0.2 Changes
- Removed unused files: `service-registry.js`, `subdomain-registry.js`
- Added new utility: `logger.js`
- Fixed 13 domain confusion vulnerabilities
- Fixed dark mode styling issues across multiple sections:
  - Historical Records table (white background → `var(--card-bg)`)
  - Geographic Distribution table
  - Data Sovereignty sections (sovereignty-summary, location cards, risk cards, alerts)
  - Disclaimer recommendation boxes
  - Replaced all hardcoded `#495057`, `#6c757d`, `#f8f9fa`, `#e9ecef` with CSS variables
- Added subdomain link styling with no distinction between visited/unvisited (both use `var(--accent-blue)`)
- Fixed "undefined" source in historical records table
- Fixed source tracking through subdomain discovery pipeline
- Optimized PDF exports for better space management (without losing data)
- Added subdomain associations to Services section in PDF
- Migrated from Cert Spotter API v0 to SSLMate CT Search API v1
- Removed OTX AlienVault API (requires authentication)
- Removed duplicate `createSubdomainLink()` method in ui-renderer.js
- Removed ~300 lines of dead code

### Files Currently in Use (as of v1.4.0)
**JavaScript (15 files):**
1. common.js
2. logger.js
3. app.js
4. dns-analyzer.js
5. service-detection-engine.js
6. data-processor.js
7. ui-renderer.js
8. analysis-controller.js
9. ai-analyzer.js
10. ai-chat.js
11. chat-app.js (chat.html page controller - experimental AI Chat)
12. export-manager.js
13. visualizer.js
14. storage-manager.js
15. theme-toggle.js

**Vendored runtime (lazy-loaded, not precached):**
- js/vendor/web-llm.esm.js (on-device AI fallback engine, Issue #15)

**CSS (1 file):**
- style.css

**HTML (3 files):**
- index.html
- chat.html (experimental AI Chat over stored analyses)
- about.html

## Notes for AI Agents

- Always confirm understanding before making destructive changes
- When optimizing, explain reasoning for each change
- Provide before/after comparisons for clarity
- Ask for clarification if instructions conflict with these guidelines
- Prioritize security and maintainability over clever code
- When in doubt, follow the principle of least surprise

<!-- aidc:core-logics:start -->
# Shared Agent Guidance (aidc)

Read `/opt/CORE_LOGICS/patternlist.md` before starting work.

Use `/opt/CORE_LOGICS` for reusable guidance that should survive beyond this repo. Add broadly useful patterns there on the current project branch rather than storing them only in repo-local scratch files.

Keep project edits inside `/workspace` unless the task explicitly targets `/opt/CORE_LOGICS`.

## Security guardrails (non-negotiable)

Before declaring any code task complete, run **`aidc-scan`** (on PATH inside
the container) and fix every finding above LOW. It scopes itself to your
changed files and picks the right scanners automatically — semgrep + secrets
always; shellcheck/bandit/gosec/cargo-audit/bundle-audit/npm-audit when the
matching files changed; dependency vetting (`vet`) and the SBOM/license gate
only when manifests or the LICENSE changed. `aidc-scan --all` scans the whole
repo; individual scanners remain available directly (see `docs/security.md`
in the aidc repo for the full matrix).

Non-negotiable regardless of change size: never dismiss findings as "out of
scope" or "pre-existing" without explicit user confirmation — fix or flag,
never silently skip. When findings exist, the work is not done: fix them,
re-run `aidc-scan`, and only then report the task as complete. If anything
looks like a live credential, also run `trufflehog filesystem --no-update .`.

(For Claude Code a Stop hook enforces this mechanically; other agents follow
this text — same rule either way.)

## Pre-completion review (non-negotiable for code changes)

Deterministic gates — tests, coverage, `aidc-scan` — cannot catch semantic
bugs: unreachable fallbacks, double-counted aggregations, code that
contradicts the change's own stated intent. Before declaring any code task
complete, review the full diff (`git diff <base>` plus untracked files)
against the checklist below, in two stages:

1. **Self-review** — re-read your own diff, checklist item by item.
2. **Fresh-eyes review** — when the agent can spawn subagents (Claude Code
   `Task`, opencode `task`), hand a fresh subagent only the diff, the task
   description, and the repo's guidance docs — never your implementation
   reasoning — and ask it to find checklist violations. Triage every finding:
   fix the real ones, refute the rest with specifics.

Checklist (distilled from real bugs AI PR reviewers caught after the fact):

- **Fallback-defeating error paths**: no early return or error branch makes
  a designed or documented fallback unreachable.
- **Aggregations over shared resources**: per-client/per-process counters
  are deduplicated by identity; a record with missing or unknown attribution
  is skipped, never counted against every candidate.
- **Intent traceability**: every normative statement written for this change
  (commit-message draft, PR body, README/docs sections touched) is checked
  against the diff.
- **Repo directives**: every explicit, checkable directive in the target
  repo's AGENTS.md / CONTRIBUTING (naming, docstrings, structure) is
  verified against the diff.
- **Test hermeticity**: new tests pass on any machine — no dependence on
  host-installed tools or hardware; tool lookup is injectable so
  absence-cases test cleanly.
- **Lookup tables**: device/capability/compatibility tables are verified
  against a source, not memory.

Then record the outcome (this is what the review gate checks):

    aidc-review-record "findings fixed; deferrals with reasons"

Fix every real finding, or surface it to the user with your reasoning — the
same fix-or-flag rule as the scan gate. Any edit after the review invalidates
the record: re-review and re-record. (Claude Code, opencode, and cursor-agent
enforce the record mechanically — Stop hook, session.idle plugin, and `stop`
hook respectively; other agents follow this text — same rule either way.)

## Testing & coverage

Every code change ships with tests. Aim for full coverage of the lines you add or change — cover the happy path, edge cases, and error handling, not just the obvious case. If a line is genuinely untestable, say why in the change.

Run the project's coverage tool and confirm the changed code is exercised before declaring work complete:

- **Go**: `go test -cover ./...`
- **Python**: `pytest --cov` (`coverage run -m pytest` + `coverage report`)
- **Rust**: `cargo llvm-cov` (or `cargo tarpaulin`)
- **Node**: `npm test -- --coverage` (`jest --coverage` / `vitest run --coverage`)
- **Ruby**: SimpleCov via `bundle exec rspec`

Coverage tools that aren't pre-installed can be added per project in `.devcontainer/project-setup.sh`.

## Documentation & changelog

Scale the paperwork to the change:

- **Trivial changes** (typo, comment, formatting — no logic, no dependencies,
  no security surface): no changelog or session-log entry required.
- **Everything else** updates **both** changelog files:
  - `CHANGELOG.md` — one high-level bullet under the right heading, in
    [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) format.
  - `DETAILED_CHANGELOG.md` — a dated long-form entry (what / why / how /
    commands / verification / notes), newest first.

When you do document, document properly: record the exact commands run, the
reasoning behind decisions, errors hit and how they were resolved — enough
for someone to audit, reproduce, or roll back the change without re-deriving
it.

## Session log convention

Working sessions that change behavior or configuration write a log to
`logs/YYYY-MM-DD-<slug>.md` (session date + short kebab-case slug). Read-only
or purely conversational sessions don't need one. Existing entries are the
template — match their structure: symptom → diagnosis → change (with diff) →
commands → verification → notes. See `logs/README.md`.
<!-- aidc:core-logics:end -->
