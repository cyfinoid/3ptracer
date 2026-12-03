// Dependency-free tests for DKIM cryptographic primitive analysis.
// Run with: node --test dkim-crypto.test.cjs
const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

// The browser scripts are classic scripts, so load them into a sandbox with the
// globals they expect instead of adding a module system to the project.
function loadProject() {
    const sandbox = {
        console: { log() {}, warn() {}, error() {}, debug() {} },
        atob,
        btoa,
        setTimeout,
        clearTimeout,
        fetch: () => { throw new Error('network disabled in tests'); },
        document: { addEventListener() {}, getElementById() { return null; } },
        CommonUtils: { isDomainOrSubdomain: () => false, escapeHtml: (value) => value }
    };
    sandbox.window = sandbox;
    sandbox.globalThis = sandbox;

    const context = vm.createContext(sandbox);
    for (const file of ['js/common.js', 'js/service-detection-engine.js', 'js/dns-analyzer.js']) {
        vm.runInContext(fs.readFileSync(path.join(__dirname, file), 'utf8'), context, { filename: file });
    }
    vm.runInContext(
        'globalThis.__exports = { DNSAnalyzer, ServiceDetectionEngine };',
        context,
        { filename: 'exports.js' }
    );
    return sandbox.__exports;
}

const { DNSAnalyzer, ServiceDetectionEngine } = loadProject();
const analyzer = new DNSAnalyzer();
const detector = new ServiceDetectionEngine();

// Real key records captured from public DNS (1024-bit Mailchimp, 2048-bit SendGrid).

const MAILCHIMP_1024 = "k=rsa; p=MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQDbNrX2cY/GUKIFx2G/1I00ftdAj713WP9AQ1xir85i89sA2guU0ta4UX1Xzm06XIU6iBP41VwmPwBGRNofhBVR+e6WHUoNyIR4Bn84LVcfZE20rmDeXQblIupNWBqLXM1Q+VieI/eZu/7k9/vOkLSaQQdml4Cv8lb3PcnluMVIhQIDAQAB;";

const SENDGRID_2048 = "k=rsa; t=s; p=MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAwzNsUhqO6qMM/botbDwUHE/zCmOmgl66HSOVP44Xc6/XG5UlgaYleREQHLjxYGpZVPPwHpotux3BquJY8RloNy+mCnVAfx9xsqE+ENCU5/Qr9AbeFLO/ckUARaNUlSaLuxs70Cs2raA+RL3I5Info7doju0Fy1RUyHOZMGmGbmRSFaZd6VQ3qjmv+IT8AOYjiOqr/ Izr8FW4PUkqKSY+120gZexOW7kBhHesWdsS9YjDePXCZ40uwKr5y9NMs+hQG4rnrMoCMS4QUCqucpL/saG4kUt+ocEISWx7dOIZR22AU4CfVzJsc1iFA7e8HWPUj5nWKDLlR1zjr7YFA6n43wIDAQAB";

test('derives the RSA modulus size from a 1024-bit key', () => {
    const parsed = analyzer.parseDKIMRecord(MAILCHIMP_1024, 'k1');
    assert.strictEqual(parsed.crypto.keyBits, 1024);
    assert.strictEqual(parsed.crypto.keyType, 'rsa');
    assert.deepStrictEqual(Array.from(parsed.crypto.weaknesses, (w) => w.type), ['Weak DKIM Key']);
    assert.strictEqual(parsed.crypto.weaknesses[0].risk, 'medium');
});

test('accepts a 2048-bit key without findings', () => {
    const parsed = analyzer.parseDKIMRecord(SENDGRID_2048, 's1');
    assert.strictEqual(parsed.crypto.keyBits, 2048);
    assert.strictEqual(parsed.crypto.weaknesses.length, 0);
});

test('flags sub-1024-bit keys as high risk', () => {
    const parsed = analyzer.parseDKIMRecord('v=DKIM1; k=rsa; p=MFwwDQYJKoZIhvcNAQEBBQADSwAwSAJBALawgzhJPQ5GC/UTCKBe9SK4HseZeVvUk7Qh8E1ewpy4oSwwj9TqNghkRbjcoo5IfQ6fvwaUejTkD+x12pZy2kMCAwEAAQ==', 'tiny');
    assert.strictEqual(parsed.crypto.keyBits, 512);
    assert.strictEqual(parsed.crypto.weaknesses[0].type, 'Weak DKIM Key');
    assert.strictEqual(parsed.crypto.weaknesses[0].risk, 'high');
});

test('detects a revoked key (empty p= tag)', () => {
    const parsed = analyzer.parseDKIMRecord('v=DKIM1; k=rsa; p=', '20230601');
    assert.strictEqual(parsed.crypto.revoked, true);
    assert.strictEqual(parsed.crypto.weaknesses[0].type, 'DKIM Key Revoked');
});

test('detects a record without any p= tag', () => {
    const parsed = analyzer.parseDKIMRecord('v=DKIM1; k=rsa', 'nop');
    assert.strictEqual(parsed.crypto.weaknesses[0].type, 'DKIM Key Malformed');
});

test('detects undecodable key material without throwing', () => {
    const parsed = analyzer.parseDKIMRecord('v=DKIM1; k=rsa; p=AAAA', 'bad');
    assert.strictEqual(parsed.crypto.keyBits, null);
    assert.strictEqual(parsed.crypto.weaknesses[0].type, 'DKIM Key Not Parseable');
});

test('flags SHA-1 in h= and testing mode in t=', () => {
    const parsed = analyzer.parseDKIMRecord(`v=DKIM1; k=rsa; h=sha1:sha256; t=y:s; p=${SENDGRID_2048.split('p=')[1]}`, 'sel');
    const types = parsed.crypto.weaknesses.map((w) => w.type);
    assert.deepStrictEqual(Array.from(parsed.crypto.hashAlgorithms), ['sha1', 'sha256']);
    assert.strictEqual(parsed.crypto.testing, true);
    assert.ok(types.includes('Weak DKIM Hash Algorithm'));
    assert.ok(types.includes('DKIM Testing Mode'));
});

test('does not flag ed25519 keys', () => {
    const parsed = analyzer.parseDKIMRecord('v=DKIM1; k=ed25519; p=11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo=', 'ed');
    assert.strictEqual(parsed.crypto.keyType, 'ed25519');
    assert.strictEqual(parsed.crypto.weaknesses.length, 0);
});

test('surfaces DKIM weaknesses as email security issues with selector context', () => {
    const weak = analyzer.parseDKIMRecord(MAILCHIMP_1024, 'k1');
    const strong = analyzer.parseDKIMRecord(SENDGRID_2048, 's1');
    const issues = detector.detectEmailSecurityIssues({
        DMARC: [{ data: 'v=DMARC1; p=none' }],
        DKIM: [
            { selector: 'k1', subdomain: 'k1._domainkey.example.com', data: MAILCHIMP_1024, parsedInfo: weak },
            { selector: 's1', subdomain: 's1._domainkey.example.com', data: SENDGRID_2048, parsedInfo: strong }
        ]
    });

    assert.strictEqual(issues.length, 2);
    const dkimIssue = issues.find((issue) => issue.type === 'Weak DKIM Key');
    assert.strictEqual(dkimIssue.selector, 'k1');
    assert.strictEqual(dkimIssue.keyBits, 1024);
    assert.strictEqual(dkimIssue.subdomain, 'k1._domainkey.example.com');
});

test('detectEmailSecurityIssues tolerates records without DKIM data', () => {
    assert.strictEqual(detector.detectEmailSecurityIssues({}).length, 0);
});
