// Analysis Controller - Orchestrates the entire analysis process
class AnalysisController {
    constructor(dependencies = {}) {
        // Use dependency injection with fallbacks
        this.dnsAnalyzer = dependencies.dnsAnalyzer || new DNSAnalyzer();
        this.serviceDetector = dependencies.serviceDetector || new ServiceDetectionEngine();
        this.dataProcessor = dependencies.dataProcessor || new DataProcessor();
        this.uiRenderer = dependencies.uiRenderer || new UIRenderer();
        
        // API notifications
        this.apiNotifications = [];
    }
    
    // Extract email addresses from DNS records and categorize them
    extractEmailAddresses(domain, dmarcRecords, txtRecords, tlsRptRecord) {
        const emails = {
            internal: [],  // Emails belonging to the analyzed domain
            external: []   // Emails belonging to third-party services
        };
        
        // DNS proxy/service emails to exclude
        const excludePatterns = [
            /^dns@/i, /^hostmaster@/i, /^postmaster@/i, /^abuse@/i,
            /^noc@/i, /^admin@/i, /^webmaster@/i, /^root@/i
        ];
        
        const emailRegex = /mailto:([^\s,;>"']+)|([a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,})/g;
        const seenEmails = new Set();
        
        const processEmail = (email) => {
            if (!email) return;
            
            // Clean up the email
            email = email.replace(/^mailto:/i, '').trim().toLowerCase();
            if (!email || !email.includes('@')) return;
            
            // Skip if already seen
            if (seenEmails.has(email)) return;
            seenEmails.add(email);
            
            // Skip DNS proxy/service emails
            if (excludePatterns.some(pattern => pattern.test(email))) return;
            
            // Extract domain from email
            const emailDomain = email.split('@')[1];
            const baseDomain = domain.toLowerCase();
            
            // Check if internal (same domain or subdomain of analyzed domain)
            const isInternal = emailDomain === baseDomain || 
                              emailDomain.endsWith('.' + baseDomain);
            
            const emailInfo = {
                email: email,
                domain: emailDomain,
                source: 'Unknown'
            };
            
            if (isInternal) {
                emails.internal.push(emailInfo);
            } else {
                emails.external.push(emailInfo);
            }
        };
        
        // Extract from DMARC records (rua and ruf)
        if (dmarcRecords && dmarcRecords.length > 0) {
            for (const record of dmarcRecords) {
                const recordStr = typeof record === 'string' ? record : record.data || '';
                
                // Extract rua (aggregate reports)
                const ruaMatch = recordStr.match(/rua=([^;]+)/i);
                if (ruaMatch) {
                    const ruaEmails = ruaMatch[1].split(',');
                    for (const e of ruaEmails) {
                        const email = e.replace(/^mailto:/i, '').trim();
                        if (email.includes('@')) {
                            const info = { email: email.toLowerCase(), domain: email.split('@')[1], source: 'DMARC (rua)' };
                            if (!seenEmails.has(info.email)) {
                                seenEmails.add(info.email);
                                if (!excludePatterns.some(p => p.test(info.email))) {
                                    if (info.domain === domain.toLowerCase() || info.domain.endsWith('.' + domain.toLowerCase())) {
                                        emails.internal.push(info);
                                    } else {
                                        emails.external.push(info);
                                    }
                                }
                            }
                        }
                    }
                }
                
                // Extract ruf (forensic reports)
                const rufMatch = recordStr.match(/ruf=([^;]+)/i);
                if (rufMatch) {
                    const rufEmails = rufMatch[1].split(',');
                    for (const e of rufEmails) {
                        const email = e.replace(/^mailto:/i, '').trim();
                        if (email.includes('@')) {
                            const info = { email: email.toLowerCase(), domain: email.split('@')[1], source: 'DMARC (ruf)' };
                            if (!seenEmails.has(info.email)) {
                                seenEmails.add(info.email);
                                if (!excludePatterns.some(p => p.test(info.email))) {
                                    if (info.domain === domain.toLowerCase() || info.domain.endsWith('.' + domain.toLowerCase())) {
                                        emails.internal.push(info);
                                    } else {
                                        emails.external.push(info);
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        
        // Extract from TLS-RPT record
        if (tlsRptRecord && tlsRptRecord.reportingAddresses) {
            for (const addr of tlsRptRecord.reportingAddresses) {
                const email = addr.replace(/^mailto:/i, '').trim().toLowerCase();
                if (email.includes('@') && !seenEmails.has(email)) {
                    seenEmails.add(email);
                    if (!excludePatterns.some(p => p.test(email))) {
                        const info = { email, domain: email.split('@')[1], source: 'TLS-RPT' };
                        if (info.domain === domain.toLowerCase() || info.domain.endsWith('.' + domain.toLowerCase())) {
                            emails.internal.push(info);
                        } else {
                            emails.external.push(info);
                        }
                    }
                }
            }
        }
        
        // Extract from TXT records (look for email patterns)
        if (txtRecords && txtRecords.length > 0) {
            for (const record of txtRecords) {
                const recordStr = typeof record === 'string' ? record : record.data || '';
                
                // Skip SPF records (they don't contain emails we want)
                if (recordStr.startsWith('v=spf1')) continue;
                
                // Find all email patterns
                let match;
                while ((match = emailRegex.exec(recordStr)) !== null) {
                    const email = (match[1] || match[2]).toLowerCase();
                    if (email && !seenEmails.has(email)) {
                        seenEmails.add(email);
                        if (!excludePatterns.some(p => p.test(email))) {
                            const info = { email, domain: email.split('@')[1], source: 'TXT Record' };
                            if (info.domain === domain.toLowerCase() || info.domain.endsWith('.' + domain.toLowerCase())) {
                                emails.internal.push(info);
                            } else {
                                emails.external.push(info);
                            }
                        }
                    }
                }
            }
        }
        
        return emails;
    }

    // Quick + Email Checks - Combined mode (merged Quick Scan + Email Scan)
    // Fast analysis with main domain DNS + comprehensive email security checks
    async analyzeQuickEmail(domain) {
        const startTime = performance.now();
        try {
            console.log(`⚡📧 Starting QUICK + EMAIL CHECKS for domain: ${domain}`);
            
            this.clearInternalState(domain);
            this.setupAPINotifications();
            this.addAPINotification('Quick + Email Checks', 'Running combined mode: main domain analysis + comprehensive email security checks (no subdomain discovery)', 'info');
            
            // Phase 1: Analyze main domain (includes all DNS record types)
            this.uiRenderer.updateProgress(10, 'Analyzing main domain DNS records...');
            const mainDomainResults = await this.analyzeMainDomain(domain);
            
            // Phase 2: Query additional email-specific records
            this.uiRenderer.updateProgress(20, 'Querying email records (MX, SPF, DMARC)...');
            const mxRecords = mainDomainResults?.records?.MX || await this.dnsAnalyzer.queryDNS(domain, 'MX') || [];
            const txtRecords = mainDomainResults?.records?.TXT || await this.dnsAnalyzer.queryDNS(domain, 'TXT') || [];
            const dmarcRecords = await this.dnsAnalyzer.queryDNS(`_dmarc.${domain}`, 'TXT') || [];
            console.log(`📬 MX Records: ${mxRecords.length}, TXT Records: ${txtRecords.length}, DMARC: ${dmarcRecords.length}`);
            
            // Phase 3: SPF Chain Analysis (recursive)
            this.uiRenderer.updateProgress(30, 'Analyzing SPF include chain...');
            const spfChainResult = await this.dnsAnalyzer.analyzeSPFChain(domain);
            
            // Phase 4: Check DKIM selectors (12 common ones)
            this.uiRenderer.updateProgress(40, 'Checking common DKIM selectors...');
            const dkimSelectors = ['google', 'selector1', 'selector2', 'k1', 'default', 'mail', 'dkim', 'smtp', 'mandrill', 'amazonses', 'sendgrid', 'mailchimp'];
            const dkimResults = [];
            
            for (const selector of dkimSelectors) {
                try {
                    const dkimRecord = await this.dnsAnalyzer.queryDNS(`${selector}._domainkey.${domain}`, 'TXT');
                    if (dkimRecord && dkimRecord.length > 0) {
                        const recordData = dkimRecord[0];
                        const recordStr = typeof recordData === 'string' ? recordData : (recordData.data || String(recordData));
                        // Issue #17: attach cryptographic strength assessment for the UI
                        const parsedInfo = this.dnsAnalyzer.parseDKIMRecord(recordStr, selector);
                        dkimResults.push({ selector, record: recordStr, keyStrength: parsedInfo.keyStrength });
                        console.log(`  ✅ Found DKIM selector: ${selector}`);
                    }
                } catch (e) {
                    // DKIM selector not found, continue
                }
            }
            console.log(`📧 DKIM scan complete: ${dkimResults.length} selectors found`);
            
            // Phase 5: MTA-STS
            this.uiRenderer.updateProgress(55, 'Checking MTA-STS...');
            const mtaStsRecord = await this.dnsAnalyzer.checkMTASTS(domain);
            
            // Phase 6: BIMI
            this.uiRenderer.updateProgress(65, 'Checking BIMI...');
            const bimiRecord = await this.dnsAnalyzer.checkBIMI(domain);
            
            // Phase 7: SMTP TLS Reporting
            this.uiRenderer.updateProgress(75, 'Checking SMTP TLS Reporting...');
            const tlsRptRecord = await this.dnsAnalyzer.checkSMTPTLSReporting(domain);
            
            // Extract SPF record from TXT records
            const spfRecords = txtRecords.filter(r => {
                const data = typeof r === 'string' ? r : (r.data || '');
                return data.toLowerCase().startsWith('v=spf1');
            });
            
            // Build email results object
            const emailResults = {
                domain: domain,
                records: {
                    MX: mxRecords,
                    TXT: txtRecords,
                    SPF: spfRecords,
                    DMARC: dmarcRecords
                },
                dkimSelectors: dkimResults,
                spfChain: spfChainResult,
                mtaSts: mtaStsRecord,
                bimi: bimiRecord,
                tlsRpt: tlsRptRecord
            };
            
            // Phase 8: Security analysis (no subdomains)
            this.uiRenderer.updateProgress(85, 'Performing security analysis...');
            const securityResults = await this.performSecurityAnalysis(mainDomainResults, []);
            
            // Issue #17: DKIM cryptographic strength in quick-email mode
            this.auditDKIMKeyStrength(dkimResults, securityResults);

            // Add email-specific security data
            const extractedEmails = this.extractEmailAddresses(domain, dmarcRecords, txtRecords, tlsRptRecord);
            securityResults.emailSecurity = {
                isEmailFocused: true,
                dkimSelectors: dkimResults,
                mxRecords: mxRecords,
                dmarcRecords: dmarcRecords,
                txtRecords: txtRecords,
                extractedEmails: extractedEmails
            };
            securityResults.spfChainAnalysis = spfChainResult;
            securityResults.mtaSts = mtaStsRecord;
            securityResults.bimi = bimiRecord;
            securityResults.smtpTlsReporting = tlsRptRecord;
            
            // Phase 9: Final processing
            this.uiRenderer.updateProgress(92, 'Finalizing results...');
            const processedData = this.processResults(mainDomainResults, [], securityResults);
            processedData.analysisMode = 'quickEmail';
            processedData.emailResults = emailResults;
            if (processedData.stats) {
                processedData.stats.analysisMode = 'quickEmail';
                processedData.stats.mxRecords = mxRecords.length;
                processedData.stats.dkimSelectors = dkimResults.length;
                processedData.stats.spfLookups = spfChainResult?.lookupCount || 0;
            }
            
            // Phase 10: Display results
            const elapsed = ((performance.now() - startTime) / 1000).toFixed(1);
            this.uiRenderer.updateProgress(100, `Quick + Email checks complete in ${elapsed}s`);
            processedData.scanTime = elapsed;
            if (processedData.stats) processedData.stats.scanTime = elapsed;
            // Issue #15/#18: persist the completed analysis (IndexedDB) and
            // hand it to the on-device AI modules BEFORE rendering, together
            // with the stored analysis id the sidebar session is keyed on.
            await this.finalizeAI(processedData, securityResults, domain);
            this.displayResults(processedData, securityResults);
            if (window.aiChat) await window.aiChat.loadSession();

            // Enable export
            if (window.exportManager) {
                const interestingFindings = this.getInterestingFindings(processedData);
                const enhancedProcessedData = { ...processedData, dataProcessor: this.dataProcessor };
                window.exportManager.setAnalysisData(enhancedProcessedData, securityResults, domain, interestingFindings);
            }
            
            console.log(`⚡📧 Quick + Email checks complete for ${domain} in ${elapsed}s`);
            
        } catch (error) {
            console.error('Quick + Email checks failed:', error);
            this.uiRenderer.showError('Quick + Email checks failed: ' + error.message);
            throw error;
        }
    }

    // L7: Deep scan mode - thorough analysis
    // Main analysis method with progressive display (Standard Scan)
    async analyzeDomain(domain) {
        const startTime = performance.now();
        try {
            console.log(`🚀 Starting analysis for domain: ${domain}`);
            
            // Clear all internal state
            this.clearInternalState(domain);
            
            // Setup API notification handling
            this.setupAPINotifications();
            
            // Phase 1: Analyze main domain (fast)
            this.uiRenderer.updateProgress(10, 'Analyzing main domain...');
            const mainDomainResults = await this.analyzeMainDomain(domain);
            
            // 🚀 SHOW IMMEDIATE RESULTS - Display main domain analysis right away
            this.uiRenderer.updateProgress(15, 'Displaying initial results...');
            await this.displayProgressiveResults(mainDomainResults, [], [], {});
            
            // Phase 2: Discover subdomains (slow - can take 10-30 seconds)
            this.uiRenderer.updateProgress(20, 'Discovering subdomains from multiple sources...');
            const subdomains = await this.discoverSubdomainsWithProgress(domain);
            
            // Phase 3: Analyze subdomains progressively
            this.uiRenderer.updateProgress(40, 'Analyzing discovered subdomains...');
            const subdomainResults = await this.analyzeSubdomainsWithProgress(subdomains, mainDomainResults);
            
            // Phase 4: Get ASN information
            this.uiRenderer.updateProgress(70, 'Getting network information...');
            await this.enrichWithASNInfo(subdomainResults);
            
            // Phase 5: Security analysis
            this.uiRenderer.updateProgress(85, 'Performing security analysis...');
            const securityResults = await this.performSecurityAnalysis(mainDomainResults, subdomainResults);
            
            // Phase 6: Final processing and display
            this.uiRenderer.updateProgress(95, 'Finalizing results...');
            const processedData = this.processResults(mainDomainResults, subdomainResults, securityResults);
            processedData.analysisMode = 'standard';
            if (processedData.stats) processedData.stats.analysisMode = 'standard';
            
            // Phase 7: Show complete results
            const elapsed = ((performance.now() - startTime) / 1000).toFixed(1);
            this.uiRenderer.updateProgress(100, `Analysis complete in ${elapsed}s`);
            processedData.scanTime = elapsed;
            if (processedData.stats) processedData.stats.scanTime = elapsed;
            // Issue #15/#18: persist the completed analysis (IndexedDB) and
            // hand it to the on-device AI modules BEFORE rendering, together
            // with the stored analysis id the sidebar session is keyed on.
            await this.finalizeAI(processedData, securityResults, domain);
            this.displayResults(processedData, securityResults);
            if (window.aiChat) await window.aiChat.loadSession();

            // Enable export functionality with enhanced data
            console.log('🔍 Checking export manager availability:', !!window.exportManager);
            if (window.exportManager) {
                console.log('📊 Setting analysis data for export...');
                
                // Get interesting findings (same as displayed in UI)
                const interestingFindings = this.getInterestingFindings(processedData);
                
                // Add dataProcessor reference to processedData for export (same as UIRenderer)
                const enhancedProcessedData = {
                    ...processedData,
                    dataProcessor: this.dataProcessor
                };
                
                window.exportManager.setAnalysisData(enhancedProcessedData, securityResults, domain, interestingFindings);
                console.log('✅ Export data set successfully');
            } else {
                console.error('❌ Export manager not available');
            }
            
            console.log(`🎉 Analysis complete for ${domain} in ${elapsed}s`);
            if (window.logger) {
                window.logger.stats('Analysis Complete', processedData.stats);
            }
            
            // L1, L2, L5: Setup visualizations
            if (window.visualizer) {
                window.visualizer.setData(processedData, securityResults);
                window.visualizer.showAllVisualizations();
            }
            
        } catch (error) {
            console.error('❌ Analysis failed:', error);
            this.uiRenderer.showError('Analysis failed: ' + error.message);
        }
    }

    // Clear all internal state
    clearInternalState(domain) {
        this.dnsAnalyzer.resetStats();
        this.dnsAnalyzer.setCurrentDomain(domain);
        this.dataProcessor.clearProcessedData();
        this.apiNotifications = [];
        
        console.log('🧹 All internal state cleared for new analysis');
    }

    // Setup API notification handling
    setupAPINotifications() {
        this.dnsAnalyzer.onAPINotification((apiName, status, message) => {
            this.addAPINotification(apiName, status, message);
        });
    }

    // Analyze main domain
    async analyzeMainDomain(domain) {
        console.log(`📋 Analyzing main domain: ${domain}`);
        
        const mainDomainResults = await this.dnsAnalyzer.analyzeMainDomain(domain);
        if (window.logger) {
            window.logger.debugJSON('Main domain analysis complete:', mainDomainResults.records || {});
        }
        
        // Detect services from main domain
        if (mainDomainResults.records) {
            const services = this.serviceDetector.detectServices(mainDomainResults.records, domain);
            mainDomainResults.services = services;
            if (window.logger) {
                window.logger.debugJSON('Services detected from main domain:', services);
            }
            console.log(`✅ Found ${services.length} services from main domain`);
        }
        
        return mainDomainResults;
    }

    // Discover subdomains with progress feedback and timeout
    async discoverSubdomainsWithProgress(domain) {
        console.log(`🔍 Discovering subdomains for ${domain} with progress feedback...`);
        
        // Update progress for each source
        this.uiRenderer.updateProgress(22, 'Querying Certificate Transparency logs...');
        this.addAPINotification('Certificate Transparency', 'Querying crt.sh and other CT logs (may take 30-90 seconds)...', 'info');
        
        try {
            // Use the new optimized discovery approach
            const subdomains = await this.dnsAnalyzer.getSubdomainsFromCT(domain);
            
            // Get final stats from discovery queue
            const discoveryStats = this.dnsAnalyzer.discoveryQueue.getStats();
            
            this.uiRenderer.updateProgress(35, `Found ${discoveryStats.total} subdomains, processed ${discoveryStats.processed}`);
            this.addAPINotification('Subdomain Discovery', `Found ${discoveryStats.total} subdomains from Certificate Transparency logs`, 'success');
            
            if (window.logger) {
                window.logger.debugJSON('Subdomains discovered:', subdomains);
            }
            console.log(`✅ Found and processed ${subdomains.length} subdomains`);
            
            return subdomains;
            
        } catch (error) {
            console.warn(`⚠️ Subdomain discovery error:`, error.message);
            
            // Get detailed API status information
            const apiStatuses = this.dnsAnalyzer.getCTApiStatuses();
            
            if (error.message.includes('timeout')) {
                // Generate detailed timeout message
                let timeoutMessage = 'Certificate Transparency APIs timeout after 90 seconds: ';
                const timeoutDetails = [];
                
                // Check if we have API status information
                if (apiStatuses && (apiStatuses.completed.length > 0 || apiStatuses.timeout.length > 0 || apiStatuses.failed.length > 0)) {
                    if (apiStatuses.completed.length > 0) {
                        timeoutDetails.push(`✅ ${apiStatuses.completed.join(', ')} succeeded`);
                    }
                    if (apiStatuses.timeout.length > 0) {
                        timeoutDetails.push(`⏰ ${apiStatuses.timeout.join(', ')} timed out`);
                    }
                    if (apiStatuses.failed.length > 0) {
                        timeoutDetails.push(`❌ ${apiStatuses.failed.join(', ')} failed`);
                    }
                    timeoutMessage += timeoutDetails.join('; ');
                } else {
                    // Fallback message when API status tracking isn't available
                    timeoutMessage += 'External Certificate Transparency APIs (crt.sh, SSLMate CT Search, HackerTarget) are responding slowly';
                }
                
                this.addAPINotification('Certificate Transparency', timeoutMessage + '. Continuing analysis with any available subdomain data.', 'warning');
            } else {
                this.addAPINotification('Subdomain Discovery', `Warning: ${error.message}. Continuing with available data.`, 'warning');
            }
            
            // FIXED: Return processed subdomain results even when discovery times out
            const processedResults = this.dnsAnalyzer.getProcessedSubdomainResults();
            if (processedResults.length > 0) {
                console.log(`✅ Returning ${processedResults.length} processed subdomain results despite timeout`);
                this.addAPINotification('Subdomain Discovery', `Found ${processedResults.length} subdomains that were processed before timeout`, 'success');
                return processedResults.map(result => result.subdomain);
            }
            
            // Continue with empty array if no processed results available
            return [];
        }
    }

    // Analyze subdomains with progressive updates
    async analyzeSubdomainsWithProgress(subdomains, mainDomainResults) {
        console.log(`📊 Analyzing ${subdomains.length} subdomains with progressive updates...`);
        
        if (subdomains.length === 0) {
            console.log(`ℹ️ No subdomains to analyze`);
            
            // FIXED: Check if we have processed results available
            const processedResults = this.dnsAnalyzer.getProcessedSubdomainResults();
            if (processedResults.length > 0) {
                console.log(`✅ Found ${processedResults.length} processed subdomain results, using those instead`);
                this.addAPINotification('DNS Analysis', `Using ${processedResults.length} previously processed subdomains`, 'info');
                return processedResults;
            }
            
            return [];
        }

        // With the new discovery queue approach, subdomains are already processed
        // Just return them directly since they're already analyzed
        console.log(`✅ Subdomains already processed via discovery queue, returning ${subdomains.length} results`);
        
        // Show progressive results with subdomains
        this.uiRenderer.updateProgress(60, `Returning ${subdomains.length} processed subdomains...`);
        await this.displayProgressiveResults(mainDomainResults, subdomains, [], {});
        
        this.addAPINotification('DNS Analysis', `Completed analysis of ${subdomains.length} subdomains`, 'success');
        if (window.logger) {
            window.logger.debugJSON('Subdomain analysis results:', subdomains);
        }
        console.log(`✅ Subdomain analysis complete: ${subdomains.length} results`);
        
        return subdomains;
    }

    // Enrich subdomain results with ASN and Shodan InternetDB information
    async enrichWithASNInfo(subdomainResults) {
        console.log(`📡 Getting ASN and Shodan InternetDB information for subdomain IPs...`);
        
        // Track unique IPs to avoid duplicate Shodan lookups
        const processedIPs = new Set();
        const shodanCache = new Map();
        
        for (const subdomain of subdomainResults) {
            // Initialize vendor with safe default
            if (!subdomain.vendor) {
                subdomain.vendor = { vendor: 'Unknown', category: 'Unknown' };
            }
            
            // Initialize shodanInfo with safe default
            subdomain.shodanInfo = null;
            
            const resolvedIPv4 = CommonUtils.getSubdomainCanonicalIPv4(subdomain);
            if (resolvedIPv4 && (!subdomain.ip || subdomain.ip !== resolvedIPv4)) {
                subdomain.ip = resolvedIPv4;
            }
            
            if (resolvedIPv4 && !subdomain.isRedirectToMain) {
                // Skip ASN and Shodan for private/internal IPs
                if (CommonUtils.isPrivateIPv4(resolvedIPv4)) {
                    subdomain.isPrivateIP = true;
                    subdomain.vendor = { vendor: 'Internal Network', category: 'internal' };
                    subdomain.asnInfo = null;
                    subdomain.shodanInfo = { notApplicable: true, reason: 'Internal IP' };
                    console.log(`  ℹ️ Skipping ASN/Shodan for private IP: ${subdomain.subdomain} (${resolvedIPv4})`);
                    continue;
                }

                // ASN lookup
                try {
                    const asnInfo = await this.dnsAnalyzer.getASNInfo(resolvedIPv4);
                    if (asnInfo && typeof asnInfo === 'object') {
                        subdomain.vendor = this.serviceDetector.classifyVendor(asnInfo);
                        subdomain.asnInfo = asnInfo;
                        if (window.logger) {
                            window.logger.debug(`ASN info for ${resolvedIPv4}: ${asnInfo.asn || 'Unknown'}`);
                        }
                    } else {
                        console.warn(`⚠️ Invalid ASN response for ${resolvedIPv4}`);
                        subdomain.vendor = { vendor: 'Unknown', category: 'Unknown' };
                        subdomain.asnInfo = null;
                    }
                } catch (error) {
                    console.warn(`⚠️ ASN lookup failed for ${resolvedIPv4}:`, error.message);
                    subdomain.vendor = { vendor: 'Unknown', category: 'Unknown' };
                    subdomain.asnInfo = null;
                }
                
                // Shodan InternetDB lookup (with caching to avoid duplicate API calls)
                try {
                    if (shodanCache.has(resolvedIPv4)) {
                        subdomain.shodanInfo = shodanCache.get(resolvedIPv4);
                    } else if (!processedIPs.has(resolvedIPv4)) {
                        processedIPs.add(resolvedIPv4);
                        const shodanInfo = await this.dnsAnalyzer.getShodanInternetDBInfo(resolvedIPv4);
                        shodanCache.set(resolvedIPv4, shodanInfo);
                        subdomain.shodanInfo = shodanInfo;
                        
                        if (shodanInfo && shodanInfo.hasData) {
                            if (window.logger) {
                                window.logger.debug(`Shodan info for ${resolvedIPv4}: ${shodanInfo.ports.length} ports, ${shodanInfo.vulns.length} vulns`);
                            }
                            
                            if (shodanInfo.vulns && shodanInfo.vulns.length > 0) {
                                console.log(`  🚨 ${subdomain.subdomain} (${resolvedIPv4}) has ${shodanInfo.vulns.length} known vulnerabilities`);
                            }
                        }
                    } else {
                        subdomain.shodanInfo = shodanCache.get(resolvedIPv4);
                    }
                } catch (error) {
                    console.warn(`⚠️ Shodan lookup failed for ${resolvedIPv4}:`, error.message);
                    subdomain.shodanInfo = null;
                }
            }
        }
        
        // Log summary
        const withShodan = subdomainResults.filter(s => s.shodanInfo && s.shodanInfo.hasData).length;
        const withVulns = subdomainResults.filter(s => s.shodanInfo && s.shodanInfo.vulns && s.shodanInfo.vulns.length > 0).length;
        console.log(`✅ Enrichment complete: ${withShodan} IPs with Shodan data, ${withVulns} with known vulnerabilities`);
    }

    // Perform comprehensive security analysis
    /**
     * Extract unique MX hostnames from raw MX records.
     * Tolerant of RRSIG/garbage entries: only accepts "priority hostname" shaped data.
     * @param {Array} mxRecords - Raw MX records (objects with .data, e.g. "10 mx.example.com.")
     * @returns {Array<string>} Unique lowercased hostnames without trailing dots
     */
    extractMXHosts(mxRecords) {
        if (!Array.isArray(mxRecords)) return [];
        const hosts = [];
        for (const record of mxRecords) {
            const data = record?.data ? String(record.data).trim() : '';
            const parts = data.split(/\s+/);
            // MX data is "priority hostname"; the hostname must contain a dot
            // (base64 RRSIG residue contains no dots, so it is filtered here)
            if (parts.length !== 2 || !/^\d+$/.test(parts[0])) continue;
            const host = parts[1].replace(/\.$/, '').toLowerCase();
            if (host && host.includes('.') && !hosts.includes(host)) {
                hosts.push(host);
            }
        }
        return hosts;
    }

    /**
     * Issue #17: surface weak cryptographic primitives found in DKIM records
     * (weak RSA key sizes, SHA-1 hash restrictions) as email security issues.
     * Accepts full-mode records (parsedInfo.keyStrength) and quick-email selector
     * results (keyStrength attached directly).
     * @param {Array} dkimRecords - DKIM record entries with key strength data
     * @param {Object} securityResults - Security results object to append issues to
     */
    auditDKIMKeyStrength(dkimRecords, securityResults) {
        // Dedupe across calls: quick-email mode audits the full-mode selector list
        // (via performSecurityAnalysis) and the 12-selector quick list, which
        // overlap - one DNS record must not produce two identical issues.
        const auditedSelectors = securityResults._dkimAuditedSelectors ||
            (securityResults._dkimAuditedSelectors = new Set());

        for (const dkimRecord of (Array.isArray(dkimRecords) ? dkimRecords : [])) {
            const strength = dkimRecord?.parsedInfo?.keyStrength || dkimRecord?.keyStrength || null;
            if (!strength) continue;
            const selector = dkimRecord?.parsedInfo?.selector || dkimRecord?.selector || 'unknown';
            if (auditedSelectors.has(selector)) continue;
            auditedSelectors.add(selector);

            // Issue #17 (PR #19 parity): revoked / malformed / undecodable keys,
            // unknown key types and weak/short keys all produce findings.
            if (strength.level === 'revoked') {
                securityResults.emailIssues.push({
                    type: 'DKIM Key Revoked',
                    risk: 'medium',
                    description: `DKIM selector '${selector}' has an empty p= tag (revoked key, RFC 6376 §3.6.1). Signatures from this selector will fail verification - typically this means the key was rotated or the service was decommissioned.`,
                    recommendation: `Remove the revoked DKIM record for selector '${selector}' if the service is gone, or republish a valid key if it is still in use.`
                });
            } else if (strength.level === 'malformed') {
                securityResults.emailIssues.push({
                    type: 'DKIM Record Malformed',
                    risk: 'low',
                    description: `DKIM selector '${selector}' publishes a record without a p= tag - no key material is advertised, so the selector cannot work.`,
                    recommendation: `Fix or remove the broken DKIM record for selector '${selector}'.`
                });
            } else if (strength.level === 'undecodable') {
                securityResults.emailIssues.push({
                    type: 'DKIM Key Unparseable',
                    risk: 'low',
                    description: `DKIM selector '${selector}' publishes key material that could not be decoded as a DER public key. The selector likely does not work.`,
                    recommendation: `Republish the DKIM record for selector '${selector}' with a valid public key.`
                });
            } else if (strength.level === 'unknown-keytype') {
                securityResults.emailIssues.push({
                    type: 'Unknown DKIM Key Type',
                    risk: 'low',
                    description: `DKIM selector '${selector}' declares an unrecognized key type: ${strength.concerns[0] || strength.algorithm}.`,
                    recommendation: `Use k=rsa (RFC 6376) or k=ed25519 (RFC 8463) for DKIM selector '${selector}'.`
                });
            } else if (strength.level === 'insufficient') {
                securityResults.emailIssues.push({
                    type: 'Weak DKIM Signing Key',
                    risk: 'high',
                    description: `DKIM selector '${selector}' uses a ${strength.keyBits}-bit RSA key. ${strength.concerns[0] || 'Keys this small allow attackers to forge signed email for this domain.'}`,
                    recommendation: `Replace the DKIM key for selector '${selector}' with at least 2048-bit RSA or Ed25519 and publish the new record.`
                });
            } else if (strength.level === 'moderate') {
                securityResults.emailIssues.push({
                    type: 'DKIM Key Below Recommended Strength',
                    risk: 'medium',
                    description: `DKIM selector '${selector}' uses a ${strength.keyBits}-bit RSA key. ${strength.concerns[0] || '1024-bit RSA is deprecated for DKIM (RFC 8301).'}`,
                    recommendation: `Generate a new 2048-bit RSA or Ed25519 key for DKIM selector '${selector}'.`
                });
            }

            // t=y: testing mode is not enforced by receivers (Issue #17, PR #19 parity)
            if (strength.testingMode) {
                securityResults.emailIssues.push({
                    type: 'DKIM Testing Mode',
                    risk: 'low',
                    description: `DKIM selector '${selector}': ${strength.concerns.find(c => c.includes('t=y')) || 't=y declares DKIM testing mode; receivers do not enforce this policy.'}.`,
                    recommendation: `If DKIM for selector '${selector}' works as intended, remove t=y from the record.`
                });
            }

            // SHA-1 hash restrictions surface as their own finding
            const hashConcern = (strength.concerns || []).find(concern => concern.includes('SHA-1'));
            if (hashConcern) {
                securityResults.emailIssues.push({
                    type: 'DKIM SHA-1 Hash Algorithm',
                    risk: 'medium',
                    description: `DKIM selector '${selector}': ${hashConcern}.`,
                    recommendation: `Update the h= tag of DKIM selector '${selector}' to allow sha256 only.`
                });
            }
        }
    }

    async performSecurityAnalysis(mainDomainResults, subdomainResults) {
        console.log(`🔒 Performing security analysis...`);
        
        const securityResults = {
            takeovers: [],
            dnsIssues: [],
            emailIssues: [],
            cloudIssues: [],
            wildcardCertificates: [],
            spfChainAnalysis: null,  // H1: SPF Include Chain Analysis
            mtaSts: null,            // H2: MTA-STS Detection
            bimi: null,              // H3: BIMI Detection
            smtpTlsReporting: null,  // H7: SMTP TLS Reporting
            dnssec: null,            // M1: DNSSEC Validation
            danglingNS: null,        // M6: Dangling NS Record Detection
            daneTLSA: null,          // L10: DANE/TLSA Record Checking
            tlsaVerification: null,  // Issue #17 follow-up: TLSA pin verification via CT
            sshfp: null              // Issue #17 follow-up: SSHFP weak crypto
        };

        // H1: Perform SPF Include Chain Analysis
        if (mainDomainResults?.domain) {
            this.uiRenderer.updateProgress(86, 'Analyzing SPF include chain...');
            try {
                securityResults.spfChainAnalysis = await this.dnsAnalyzer.analyzeSPFChain(mainDomainResults.domain);
                if (window.logger) {
                    window.logger.debugJSON('SPF chain analysis:', securityResults.spfChainAnalysis);
                }
                
                // Add warnings/errors to email issues if limit exceeded
                if (securityResults.spfChainAnalysis?.exceededLimit) {
                    securityResults.emailIssues.push({
                        type: 'SPF Lookup Limit Exceeded',
                        risk: 'high',
                        description: `SPF record exceeds RFC 7208 lookup limit: ${securityResults.spfChainAnalysis.lookupCount}/${securityResults.spfChainAnalysis.maxLookups} lookups. This may cause email delivery failures.`,
                        recommendation: 'Flatten SPF record by replacing include mechanisms with direct IP addresses, or use SPF macros strategically.'
                    });
                }
                
                // Add void lookup warnings
                if (securityResults.spfChainAnalysis?.voidLookups > 2) {
                    securityResults.emailIssues.push({
                        type: 'Excessive SPF Void Lookups',
                        risk: 'medium',
                        description: `SPF record has ${securityResults.spfChainAnalysis.voidLookups} void lookups (domains that don't exist or have no SPF). RFC 7208 recommends max 2.`,
                        recommendation: 'Remove invalid include mechanisms from SPF record.'
                    });
                }
            } catch (error) {
                console.warn('SPF chain analysis failed:', error.message);
            }
            
            // H2: Check MTA-STS
            this.uiRenderer.updateProgress(87, 'Checking MTA-STS configuration...');
            try {
                securityResults.mtaSts = await this.dnsAnalyzer.checkMTASTS(mainDomainResults.domain);
                if (window.logger) {
                    window.logger.debugJSON('MTA-STS check:', securityResults.mtaSts);
                }
                
                // Add informational finding if MTA-STS is not enabled
                if (!securityResults.mtaSts?.enabled) {
                    securityResults.emailIssues.push({
                        type: 'MTA-STS Not Configured',
                        risk: 'low',
                        description: 'MTA-STS (Mail Transfer Agent Strict Transport Security) is not configured. This email security standard helps prevent man-in-the-middle attacks on email delivery.',
                        recommendation: 'Consider implementing MTA-STS by creating _mta-sts TXT record and hosting policy file at mta-sts.domain/.well-known/mta-sts.txt'
                    });
                }
            } catch (error) {
                console.warn('MTA-STS check failed:', error.message);
            }
            
            // H3: Check BIMI
            this.uiRenderer.updateProgress(87, 'Checking BIMI configuration...');
            try {
                securityResults.bimi = await this.dnsAnalyzer.checkBIMI(mainDomainResults.domain);
                if (window.logger) {
                    window.logger.debugJSON('BIMI check:', securityResults.bimi);
                }
                // BIMI is optional, no warning if not configured
            } catch (error) {
                console.warn('BIMI check failed:', error.message);
            }
            
            // H7: Check SMTP TLS Reporting
            this.uiRenderer.updateProgress(87, 'Checking SMTP TLS Reporting...');
            try {
                securityResults.smtpTlsReporting = await this.dnsAnalyzer.checkSMTPTLSReporting(mainDomainResults.domain);
                if (window.logger) {
                    window.logger.debugJSON('SMTP TLS Reporting check:', securityResults.smtpTlsReporting);
                }
                // TLS-RPT is optional, no warning if not configured
            } catch (error) {
                console.warn('SMTP TLS Reporting check failed:', error.message);
            }
            
            // M1: Check DNSSEC
            this.uiRenderer.updateProgress(88, 'Checking DNSSEC configuration...');
            try {
                securityResults.dnssec = await this.dnsAnalyzer.checkDNSSEC(mainDomainResults.domain);
                if (window.logger) {
                    window.logger.debugJSON('DNSSEC check:', securityResults.dnssec);
                }
                
                // Add security finding if DNSSEC is not configured
                if (securityResults.dnssec?.status === 'unsigned') {
                    securityResults.dnsIssues.push({
                        type: 'DNSSEC Not Configured',
                        risk: 'low',
                        description: 'DNSSEC is not configured for this domain. DNSSEC provides authentication of DNS responses and protection against DNS spoofing.',
                        recommendation: 'Consider enabling DNSSEC with your domain registrar and DNS provider to enhance DNS security.'
                    });
                } else if (securityResults.dnssec?.status === 'insecure') {
                    securityResults.dnsIssues.push({
                        type: 'DNSSEC Partially Configured',
                        risk: 'medium',
                        description: 'DNSSEC keys are present but the chain of trust is not complete. DS records may be missing at the parent zone.',
                        recommendation: 'Verify that DS records are published at your domain registrar to complete the DNSSEC chain of trust.'
                    });
                }

                // Issue #17: warn about weak/deprecated DNSSEC signing algorithms (RFC 8624)
                const algorithmAssessment = securityResults.dnssec?.algorithmAssessment;
                if (algorithmAssessment?.weak?.length > 0) {
                    const algorithmNames = algorithmAssessment.weak
                        .map(w => `${w.name} (algorithm ${w.algorithm})`)
                        .join(', ');
                    const hasCritical = algorithmAssessment.weak.some(w => w.severity === 'critical');
                    securityResults.dnsIssues.push({
                        type: 'Weak DNSSEC Algorithm',
                        risk: hasCritical ? 'high' : 'medium',
                        description: `DNSSEC is signed using weak or deprecated algorithm(s): ${algorithmNames}. RFC 8624 deprecates these algorithms, weakening DNSSEC's tamper protection.`,
                        recommendation: 'Re-sign the zone with RSA/SHA-256 (algorithm 8), ECDSA P-256 (algorithm 13), or Ed25519 (algorithm 15).'
                    });
                }
            } catch (error) {
                console.warn('DNSSEC check failed:', error.message);
            }
            
            // Issue #17: check DKIM key strength (weak RSA keys, SHA-1 hash tags)
            this.auditDKIMKeyStrength(mainDomainResults?.records?.DKIM || [], securityResults);

            // Issue #17 follow-up: SSHFP weak cryptography (DSA / SHA-1 fingerprints)
            this.uiRenderer.updateProgress(89, 'Checking SSHFP records...');
            try {
                securityResults.sshfp = await this.dnsAnalyzer.checkSSHFP(mainDomainResults.domain);
                if (securityResults.sshfp?.weak) {
                    const weakDescriptions = securityResults.sshfp.records
                        .filter(r => r.weak)
                        .map(r => `${r.algorithmName} algorithm with ${r.fingerprintTypeName} fingerprint`)
                        .join('; ');
                    securityResults.dnsIssues.push({
                        type: 'Weak SSHFP Cryptography',
                        risk: 'medium',
                        description: `SSHFP records use weak cryptographic primitives: ${weakDescriptions}. DSA is deprecated (RFC 6594) and SHA-1 fingerprints are collision-weak, weakening SSH host verification.`,
                        recommendation: 'Replace weak SSHFP records with ECDSA or Ed25519 algorithm records using SHA-256 fingerprints (RFC 6594).'
                    });
                }
            } catch (error) {
                console.warn('SSHFP check failed:', error.message);
            }

            // M6: Check for dangling NS records
            this.uiRenderer.updateProgress(89, 'Checking for dangling NS records...');
            try {
                securityResults.danglingNS = await this.dnsAnalyzer.checkDanglingNS(mainDomainResults.domain);
                if (window.logger) {
                    window.logger.debugJSON('Dangling NS check:', securityResults.danglingNS);
                }
                
                // Add any dangling NS issues to DNS issues
                if (securityResults.danglingNS?.issues?.length > 0) {
                    for (const issue of securityResults.danglingNS.issues) {
                        securityResults.dnsIssues.push({
                            type: issue.type,
                            risk: issue.risk,
                            description: issue.description,
                            recommendation: issue.recommendation,
                            details: `Nameserver: ${issue.nameserver}`
                        });
                    }
                }
            } catch (error) {
                console.warn('Dangling NS check failed:', error.message);
            }
            
            // L10: Check for DANE/TLSA records
            this.uiRenderer.updateProgress(89, 'Checking DANE/TLSA records...');
            try {
                // Issue #16 Bug B: RFC 7672 SMTP DANE lives at _25._tcp.<mx-host>,
                // so pass the MX hostnames instead of only probing the apex.
                const mxHosts = this.extractMXHosts(mainDomainResults.records?.MX);
                securityResults.daneTLSA = await this.dnsAnalyzer.checkDANETLSA(mainDomainResults.domain, mxHosts);
                if (window.logger) {
                    window.logger.debugJSON('DANE/TLSA check:', securityResults.daneTLSA);
                }
                // DANE is informational - no warning if not configured
            } catch (error) {
                console.warn('DANE/TLSA check failed:', error.message);
            }

            // Issue #17 follow-up: verify TLSA pins against CT data (Cert Spotter)
            try {
                if (securityResults.daneTLSA?.enabled) {
                    securityResults.tlsaVerification = await this.dnsAnalyzer.verifyTLSAPins(securityResults.daneTLSA);
                    // Attach to the dane result so the DANE card can render it
                    securityResults.daneTLSA.pinVerification = securityResults.tlsaVerification;
                    for (const pin of (securityResults.tlsaVerification?.pins || [])) {
                        if (pin.verdict === 'expired') {
                            securityResults.dnsIssues.push({
                                type: 'Expired DANE Certificate',
                                risk: 'high',
                                description: `The TLSA pin for ${pin.host} matches a certificate that expired on ${pin.cert?.notAfter || 'an unknown date'}. DANE-aware senders will reject TLS connections to this service.`,
                                recommendation: `Publish a new TLSA record for ${pin.host} matching the current certificate, or renew the certificate.`
                            });
                        } else if (pin.verdict === 'revoked') {
                            securityResults.dnsIssues.push({
                                type: 'Revoked DANE Certificate',
                                risk: 'medium',
                                description: `The TLSA pin for ${pin.host} matches a revoked certificate. Revoked certificates should not be trusted for DANE validation.`,
                                recommendation: `Replace the TLSA record for ${pin.host} with one matching the current, non-revoked certificate.`
                            });
                        } else if (pin.verdict === 'unmatched') {
                            securityResults.dnsIssues.push({
                                type: 'DANE Pin Mismatch',
                                risk: 'medium',
                                description: `The TLSA record for ${pin.host} does not match any Certificate Transparency certificate for that host. This usually means the certificate was rotated without updating the TLSA record, which breaks DANE validation.`,
                                recommendation: `Re-publish the TLSA record for ${pin.host} to match the currently deployed certificate (or verify this pin uses an internal CA, which cannot be checked against CT).`
                            });
                        }
                        // 'ok', 'unverifiable', 'unsupported', 'unavailable' stay informational
                    }
                }
            } catch (error) {
                console.warn('TLSA pin verification failed:', error.message);
            }
        }

        if (mainDomainResults?.records) {
            // DNS security issues
            // push() not assign() - the arrays already contain findings pushed
            // earlier in this method (SPF chain, MTA-STS, DNSSEC, DKIM crypto);
            // assigning here silently discarded them (found via PR #19 review).
            securityResults.dnsIssues.push(...this.serviceDetector.detectDNSSecurityIssues(mainDomainResults.records));
            if (window.logger) {
                window.logger.debugJSON('DNS security issues:', securityResults.dnsIssues);
            }
            
            // Email security issues
            securityResults.emailIssues.push(...this.serviceDetector.detectEmailSecurityIssues(mainDomainResults.records));
            if (window.logger) {
                window.logger.debugJSON('Email security issues:', securityResults.emailIssues);
            }
            
            // Cloud security issues
            securityResults.cloudIssues = this.serviceDetector.detectCloudSecurityIssues(mainDomainResults.records, subdomainResults);
            if (window.logger) {
                window.logger.debugJSON('Cloud security issues:', securityResults.cloudIssues);
            }
            
            // Subdomain takeover detection
            if (mainDomainResults.records.CNAME) {
                securityResults.takeovers = this.serviceDetector.detectTakeoverFromCNAME(mainDomainResults.records.CNAME);
                if (window.logger) {
                    window.logger.debugJSON('Takeover vulnerabilities:', securityResults.takeovers);
                }
            }
        }

        // Wildcard certificate security analysis (base domain enables top-level vs subdomain scope detection)
        const wildcardCerts = this.dnsAnalyzer.getWildcardCertificates();
        if (wildcardCerts && wildcardCerts.length > 0) {
            securityResults.wildcardCertificates = this.serviceDetector.detectWildcardCertificateIssues(wildcardCerts, mainDomainResults?.domain);
            if (window.logger) {
                window.logger.debugJSON('Wildcard certificate issues:', securityResults.wildcardCertificates);
            }
        }

        // CAA record validation against certificates
        if (mainDomainResults?.records?.CAA && subdomainResults && subdomainResults.length > 0) {
            const caaViolations = this.serviceDetector.validateCertificatesAgainstCAA(
                mainDomainResults.records.CAA,
                subdomainResults
            );
            if (caaViolations.length > 0) {
                securityResults.cloudIssues.push(...caaViolations);
                if (window.logger) {
                    window.logger.debugJSON('CAA violations:', caaViolations);
                }
            }
        }

        // Check IPs and domains against abuse blocklists
        this.uiRenderer.updateProgress(88, 'Checking IPs and domains against abuse blocklists...');
        const blocklistIssues = await this.checkBlocklists(mainDomainResults, subdomainResults);
        if (blocklistIssues.length > 0) {
            securityResults.cloudIssues.push(...blocklistIssues);
            if (window.logger) {
                window.logger.debugJSON('Blocklist issues:', blocklistIssues);
            }
        }

        // Process DNS records separately from services
        const dnsRecords = mainDomainResults?.records ? 
            this.serviceDetector.processDNSRecords(mainDomainResults.records) : [];
        if (window.logger) {
            window.logger.debugJSON('DNS records:', dnsRecords);
        }
        
        securityResults.dnsRecords = dnsRecords;

        // Only count arrays that represent security issues (not analysis results like spfChainAnalysis, mtaSts, etc.)
        const issueArrays = ['takeovers', 'dnsIssues', 'emailIssues', 'cloudIssues', 'wildcardCertificates'];
        const totalIssues = issueArrays.reduce((sum, key) => sum + (securityResults[key]?.length || 0), 0);
        console.log(`✅ Security analysis complete: ${totalIssues} issues found`);
        
        return securityResults;
    }

    // Process and consolidate all results
    processResults(mainDomainResults, subdomainResults, securityResults) {
        console.log(`🔄 Processing and consolidating results...`);
        
        // Get historical records
        const historicalRecords = this.dnsAnalyzer.getHistoricalRecords();
        
        // Process all data through the data processor, including DNS records
        const processedData = this.dataProcessor.processAnalysisResults(
            mainDomainResults,
            subdomainResults,
            historicalRecords,
            securityResults?.dnsRecords || []
        );
        
        // Add XMPP subdomain service detection
        if (subdomainResults && subdomainResults.length > 0) {
            console.log(`🗨️ Detecting XMPP services from subdomains...`);
            const xmppServices = this.serviceDetector.detectXMPPServices(subdomainResults);
            if (xmppServices.length > 0) {
                console.log(`✅ Found ${xmppServices.length} XMPP services`);
                // Add XMPP services to the processed data services
                if (!processedData.services) processedData.services = new Map();
                xmppServices.forEach(service => {
                    const key = `${service.subdomain}-xmpp`;
                    processedData.services.set(key, service);
                });
            }
        }
        
        // NEW: Add Data Sovereignty Analysis
        console.log(`🌍 Running data sovereignty analysis...`);
        const sovereigntyData = this.dataProcessor.analyzeSovereignty();        
        processedData.sovereigntyAnalysis = sovereigntyData;
        
        if (window.logger) {
            window.logger.debugJSON('Processed data:', processedData);
        }
        console.log(`✅ Data processing complete with sovereignty analysis`);
        
        return processedData;
    }

    // Display progressive results (main domain first, then updates)
    async displayProgressiveResults(mainDomainResults, subdomainResults, historicalRecords, securityResults) {
        console.log(`🎨 Displaying progressive results (${subdomainResults.length} subdomains so far)...`);
        
        // Process available data
        const processedData = this.processResults(mainDomainResults, subdomainResults, securityResults);
        
        // Get interesting findings from available subdomains
        const interestingFindings = subdomainResults.length > 0 ? 
            this.getInterestingFindings(processedData) : [];
        
        // Add dataProcessor reference to processedData for UIRenderer
        const enhancedProcessedData = {
            ...processedData,
            dataProcessor: this.dataProcessor
        };
        
        // Display what we have so far with progressive flag
        this.uiRenderer.displayResults(
            enhancedProcessedData,
            securityResults,
            interestingFindings,
            this.apiNotifications,
            true // isProgressive = true
        );
        
        console.log(`✅ Progressive results displayed`);
    }

    // Issue #15/#18 (persistence): save the completed analysis to IndexedDB and
    // hand it to the on-device AI modules, keyed on the stored analysis id so
    // the sidebar chat and summary survive page reloads.
    async finalizeAI(processedData, securityResults, domain) {
        let interestingFindings = [];
        try {
            interestingFindings = this.getInterestingFindings(processedData);
        } catch (error) {
            // never let findings analysis break result handoff - the UI section
            // and exports tolerate an empty list, and the scan itself succeeded
            if (window.logger) window.logger.debug('Interesting findings analysis failed:', error);
        }
        // Stamp the domain onto the processed data: the AI summary, chat
        // session records, and sidebar status all read stats.domain /
        // processedData.domain, which the pipeline itself does not populate.
        processedData.domain = domain;
        if (processedData.stats) processedData.stats.domain = domain;
        let analysisId = null;
        if (window.storageManager) {
            try {
                // saveAnalysis dispatches 3ptracer:analysis-persisted, which
                // keeps the stored-analyses dropdown current.
                analysisId = await window.storageManager.saveAnalysis({
                    domain: domain,
                    analysisMode: processedData.analysisMode || 'standard',
                    processedData: processedData,
                    securityResults: securityResults,
                    interestingFindings: interestingFindings
                });
            } catch (error) {
                if (window.logger) window.logger.debug('Analysis persistence failed:', error);
            }
        }
        if (window.aiAnalyzer) {
            window.aiAnalyzer.setContext(processedData, securityResults, interestingFindings);
        }
        if (window.aiChat) {
            window.aiChat.setContext(processedData, securityResults, this.dnsAnalyzer, analysisId);
        }
        return analysisId;
    }

    // Display all results
    displayResults(processedData, securityResults) {
        console.log(`🎨 Rendering results...`);
        
        // Get interesting findings
        const interestingFindings = this.getInterestingFindings(processedData);
        
        // Add dataProcessor reference to processedData for UIRenderer
        const enhancedProcessedData = {
            ...processedData,
            dataProcessor: this.dataProcessor
        };
        
        // Render everything
        this.uiRenderer.displayResults(
            enhancedProcessedData,
            securityResults,
            interestingFindings,
            this.apiNotifications
        );
        
        console.log(`✅ Results displayed successfully`);
    }

    // Get interesting infrastructure findings (only from active subdomains)
    getInterestingFindings(processedData) {
        // Use the DataProcessor's method to get only active subdomains
        const activeSubdomains = this.dataProcessor.getActiveSubdomains();
        const totalSubdomains = Array.from(processedData.subdomains.values()).length;
        
        if (window.logger) {
            window.logger.debug(`Analyzing interesting findings for ${activeSubdomains.length} active subdomains (out of ${totalSubdomains} total)`);
        }
        
        return this.serviceDetector.detectInterestingInfrastructureFindings({}, activeSubdomains);
    }

    // Check IPs and domains against abuse blocklists
    async checkBlocklists(mainDomainResults, subdomainResults) {
        const issues = [];
        const checkedIPs = new Set();
        const checkedDomains = new Set();

        console.log(`🔍 Checking IPs and domains against abuse blocklists...`);

        // Check main domain against all blocklists (Spamhaus DBL, SURBL, URIBL)
        if (mainDomainResults?.domain) {
            const domain = mainDomainResults.domain;
            if (!checkedDomains.has(domain)) {
                checkedDomains.add(domain);
                try {
                    // M5: Check against all blocklists
                    const blocklistResults = await this.dnsAnalyzer.checkDomainAgainstAllBlocklists(domain);
                    for (const result of blocklistResults) {
                        if (result.listed) {
                            issues.push({
                                type: 'malicious_domain',
                                risk: result.severity,
                                description: `Domain is listed in ${result.blocklist}: ${result.threats}`,
                                recommendation: 'This domain is flagged in abuse blocklists. Review and investigate the domain reputation. Consider removing or replacing this domain if it is associated with malicious activity.',
                                domain: domain,
                                blocklist: result.blocklist,
                                threats: result.threats,
                                codes: result.codes?.join(', ') || result.lists?.join(', ') || ''
                            });
                        }
                    }
                } catch (error) {
                    console.warn(`Failed to check domain ${domain} against blocklists:`, error.message);
                }
            }
        }

        // Check subdomain IPs against Spamhaus ZEN
        if (subdomainResults && subdomainResults.length > 0) {
            for (const subdomain of subdomainResults) {
                const ipToCheck = subdomain.ip || (subdomain.ipAddresses && subdomain.ipAddresses.length > 0 ? subdomain.ipAddresses[0] : null);
                
                if (ipToCheck && !checkedIPs.has(ipToCheck)) {
                    // Skip private IPs (already handled by internal_ip_exposure)
                    const privateIPInfo = this.serviceDetector.isPrivateIP(ipToCheck);
                    if (!privateIPInfo || !privateIPInfo.isPrivate) {
                        checkedIPs.add(ipToCheck);
                        try {
                            const zenResult = await this.dnsAnalyzer.checkIPAgainstSpamhausZEN(ipToCheck);
                            if (zenResult && zenResult.listed) {
                                issues.push({
                                    type: 'abuse_ip',
                                    risk: zenResult.severity,
                                    description: `IP address ${ipToCheck} is listed in ${zenResult.blocklist}: ${zenResult.blocklists}`,
                                    recommendation: 'This IP address is flagged in abuse blocklists. Review the subdomain and IP association. Consider removing or investigating this IP if it is associated with malicious activity.',
                                    subdomain: subdomain.subdomain,
                                    ip: ipToCheck,
                                    blocklist: zenResult.blocklist,
                                    blocklists: zenResult.blocklists,
                                    codes: zenResult.codes.join(', ')
                                });
                            }
                        } catch (error) {
                            console.warn(`Failed to check IP ${ipToCheck} against blocklist:`, error.message);
                        }
                    }
                }

                // M5: Check subdomain against all blocklists (Spamhaus DBL, SURBL, URIBL)
                if (subdomain.subdomain && !checkedDomains.has(subdomain.subdomain)) {
                    checkedDomains.add(subdomain.subdomain);
                    try {
                        const blocklistResults = await this.dnsAnalyzer.checkDomainAgainstAllBlocklists(subdomain.subdomain);
                        for (const result of blocklistResults) {
                            if (result.listed) {
                                issues.push({
                                    type: 'malicious_domain',
                                    risk: result.severity,
                                    description: `Subdomain is listed in ${result.blocklist}: ${result.threats}`,
                                    recommendation: 'This subdomain is flagged in abuse blocklists. Review and investigate the subdomain reputation. Consider removing or replacing this subdomain if it is associated with malicious activity.',
                                    subdomain: subdomain.subdomain,
                                    blocklist: result.blocklist,
                                    threats: result.threats,
                                    codes: result.codes?.join(', ') || result.lists?.join(', ') || ''
                                });
                            }
                        }
                    } catch (error) {
                        console.warn(`Failed to check subdomain ${subdomain.subdomain} against blocklists:`, error.message);
                    }
                }
            }
        }

        console.log(`✅ Blocklist checking complete: ${issues.length} issues found`);
        return issues;
    }

    // Add API notification
    addAPINotification(apiName, status, message) {
        this.apiNotifications.push({
            api: apiName,
            status: status,
            message: message,
            timestamp: new Date().toLocaleTimeString()
        });
        if (window.logger) {
            window.logger.debug(`API ${apiName}: ${status} - ${message}`);
        }
    }

    // Static factory method for creating a configured instance
    static create() {
        const dnsAnalyzer = new DNSAnalyzer();
        const serviceDetector = new ServiceDetectionEngine();
        const dataProcessor = new DataProcessor();
        const uiRenderer = new UIRenderer();

        // Expose uiRenderer globally for collapse/expand button onclick handlers
        window.uiRenderer = uiRenderer;

        return new AnalysisController({
            dnsAnalyzer,
            serviceDetector,
            dataProcessor,
            uiRenderer
        });
    }
} 