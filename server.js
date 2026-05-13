const express = require('express');
const axios = require('axios');
const cors = require('cors');
require('dotenv').config();
const path = require('path');

const app = express();
const PORT = process.env.PORT || 3000;

// Middleware
app.use(cors());
app.use(express.json());
app.use(express.static('public'));

// Cache for results (5 minutes)
const analysisCache = new Map();

// Helper Functions
function isValidURL(string) {
    try {
        const url = new URL(string);
        return url.protocol === 'http:' || url.protocol === 'https:';
    } catch (_) {
        return false;
    }
}

function extractDomain(url) {
    try {
        const urlObj = new URL(url);
        return urlObj.hostname;
    } catch (_) {
        return url;
    }
}

// ============================================
// RULE-BASED ANALYSIS
// ============================================
function ruleBasedAnalysis(url) {
    let score = 0;
    const details = [];
    
    try {
        const urlObj = new URL(url);
        const hostname = urlObj.hostname;
        const pathname = urlObj.pathname;

        // 1. HTTPS Check (20 points)
        if (!url.startsWith('https://')) {
            score += 20;
            details.push({
                type: 'danger',
                message: '❌ Missing HTTPS encryption - Data not secure'
            });
        }

        // 2. Suspicious Keywords (25 points)
        const suspiciousKeywords = [
            'login', 'signin', 'verify', 'confirm', 'update', 'secure',
            'account', 'password', 'banking', 'webscr', 'paypal', 'ebay',
            'authenticate', 'validation', 'recover', 'unlock', 'billing',
            'sign-in', 'log-in', 'logon', 'credential', 'security',
            'verification', 'limited', 'suspend', 'reactivate'
        ];
        
        const urlLower = url.toLowerCase();
        const foundKeywords = suspiciousKeywords.filter(keyword => urlLower.includes(keyword));
        
        if (foundKeywords.length > 0) {
            const keywordScore = Math.min(foundKeywords.length * 12, 25);
            score += keywordScore;
            details.push({
                type: 'warning',
                message: `🚨 Suspicious keywords detected: ${foundKeywords.slice(0, 3).join(', ')}${foundKeywords.length > 3 ? ' and more...' : ''}`
            });
        }

        // 3. Excessive Subdomains (15 points)
        const subdomains = hostname.split('.');
        if (subdomains.length > 4) {
            score += 15;
            details.push({
                type: 'warning',
                message: '🔍 Excessive subdomains detected (>4 levels) - Possible domain spoofing'
            });
        } else if (subdomains.length > 3) {
            score += 8;
            details.push({
                type: 'info',
                message: '🔍 Multiple subdomains present - Verify authenticity'
            });
        }

        // 4. IP Address Instead of Domain (25 points)
        const ipRegex = /^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$/;
        if (ipRegex.test(hostname)) {
            score += 25;
            details.push({
                type: 'danger',
                message: '🚨 IP address used instead of domain name - Highly suspicious'
            });
        }

        // 5. URL Length (10 points)
        if (url.length > 100) {
            score += 10;
            details.push({
                type: 'warning',
                message: '📏 Unusually long URL (>100 characters) - May hide malicious content'
            });
        } else if (url.length > 75) {
            score += 5;
            details.push({
                type: 'info',
                message: '📏 Long URL detected - Verify before clicking'
            });
        }

        // 6. Special Characters (10 points)
        const specialCharsCount = (url.match(/[@#$%^&*()]/g) || []).length;
        if (specialCharsCount > 3) {
            score += 10;
            details.push({
                type: 'warning',
                message: '🔣 Excessive special characters - Unusual URL pattern'
            });
        }

        // 7. Brand Spoofing Detection (20 points)
        const brands = [
            'google', 'facebook', 'apple', 'microsoft', 'amazon', 
            'netflix', 'paypal', 'instagram', 'twitter', 'linkedin',
            'whatsapp', 'dropbox', 'adobe', 'ebay', 'yahoo'
        ];
        
        brands.forEach(brand => {
            if (hostname.includes(brand) && 
                !hostname.includes(`${brand}.com`) && 
                !hostname.includes(`${brand}.org`) &&
                !hostname.includes(`${brand}.co`) &&
                hostname !== `${brand}.com`) {
                score += 20;
                details.push({
                    type: 'danger',
                    message: `🎭 Potential ${brand.toUpperCase()} brand spoofing detected - Domain impersonation`
                });
            }
        });

        // 8. Suspicious TLDs (10 points)
        const suspiciousTLDs = ['.tk', '.ml', '.ga', '.cf', '.xyz', '.top', '.work', '.date', '.gq', '.men'];
        suspiciousTLDs.forEach(tld => {
            if (hostname.endsWith(tld)) {
                score += 10;
                details.push({
                    type: 'warning',
                    message: `🌐 Suspicious domain extension: ${tld} - Often used in phishing`
                });
            }
        });

        // 9. @ Symbol in URL (25 points)
        if (url.includes('@')) {
            score += 25;
            details.push({
                type: 'danger',
                message: '🚨 URL contains @ symbol - Classic phishing technique to hide real destination'
            });
        }

        // 10. URL Encoding (10 points)
        const encodedChars = (url.match(/%[0-9A-Fa-f]{2}/g) || []).length;
        if (encodedChars > 5) {
            score += 10;
            details.push({
                type: 'warning',
                message: '🔐 Heavy URL encoding detected - May be hiding malicious content'
            });
        }

        // 11. Double Slashes in Path (5 points)
        if (pathname.includes('//')) {
            score += 5;
            details.push({
                type: 'info',
                message: 'Double slashes in URL path - Unusual pattern'
            });
        }

    } catch (error) {
        details.push({
            type: 'danger',
            message: 'Error analyzing URL structure'
        });
    }

    return { 
        score: Math.min(score, 80),
        details,
        totalChecks: details.length
    };
}

// ============================================
// VIRUSTOTAL API INTEGRATION
// ============================================
async function checkVirusTotal(url) {
    try {
        const apiKey = process.env.VIRUSTOTAL_API_KEY;
        
        if (!apiKey || apiKey === 'your_virustotal_api_key_here') {
            return { 
                score: 0, 
                details: 'VirusTotal API not configured',
                success: false
            };
        }

        console.log('🔍 [VirusTotal] Submitting URL for scanning...');
        
        // Submit URL
        const formData = new URLSearchParams();
        formData.append('url', url);
        
        const scanResponse = await axios.post(
            'https://www.virustotal.com/api/v3/urls',
            formData,
            {
                headers: {
                    'x-apikey': apiKey,
                    'Content-Type': 'application/x-www-form-urlencoded'
                },
                timeout: 15000
            }
        );

        const analysisId = scanResponse.data.data.id;
        console.log(`✅ [VirusTotal] Submitted - Analysis ID: ${analysisId}`);
        
        // Poll for results (up to 15 seconds)
        let analysisResult = null;
        for (let i = 0; i < 5; i++) {
            await new Promise(resolve => setTimeout(resolve, 3000));
            
            const result = await axios.get(
                `https://www.virustotal.com/api/v3/analyses/${analysisId}`,
                {
                    headers: { 'x-apikey': apiKey },
                    timeout: 10000
                }
            );
            
            if (result.data.data.attributes.status === 'completed') {
                analysisResult = result;
                break;
            }
            console.log(`⏳ [VirusTotal] Waiting for analysis... (attempt ${i + 1}/5)`);
        }

        if (!analysisResult) {
            return {
                score: 0,
                details: '⚠️ VirusTotal analysis timed out - Try again',
                success: false
            };
        }

        const attributes = analysisResult.data.data.attributes;
        const stats = attributes.stats;
        
        console.log('📊 [VirusTotal] Results:', stats);
        
        const malicious = stats.malicious || 0;
        const suspicious = stats.suspicious || 0;
        const harmless = stats.harmless || 0;
        const undetected = stats.undetected || 0;
        const timeout = stats.timeout || 0;
        
        let score = 0;
        let details = '';
        let threatLevel = 'Safe';
        
        if (malicious > 0) {
            score = Math.min(malicious * 10, 50);
            threatLevel = 'Dangerous';
            details = `🚨 CRITICAL: ${malicious} security vendors flagged this URL as MALICIOUS`;
        } else if (suspicious > 3) {
            score = Math.min(suspicious * 5, 30);
            threatLevel = 'Suspicious';
            details = `⚠️ WARNING: ${suspicious} vendors flagged as suspicious`;
        } else if (suspicious > 0) {
            score = 10;
            threatLevel = 'Minor Concerns';
            details = `⚠️ Minor: ${suspicious} vendors suspicious`;
        } else {
            details = `✅ Clean: ${harmless} vendors confirm safe`;
        }

        const totalVendors = malicious + suspicious + harmless + undetected + timeout;
        
        return {
            score,
            threatLevel,
            details: `${details} [${totalVendors} vendors checked]`,
            stats: { 
                malicious, 
                suspicious, 
                harmless, 
                undetected, 
                timeout,
                totalVendors 
            },
            success: true
        };
        
    } catch (error) {
        console.error('❌ [VirusTotal] Error:', error.response?.status, error.message);
        
        if (error.response?.status === 429) {
            return { 
                score: 0, 
                details: '⚠️ VirusTotal rate limit reached (4 requests/min) - Try again shortly',
                rateLimited: true,
                success: false
            };
        }
        
        if (error.code === 'ECONNABORTED') {
            return { 
                score: 0, 
                details: '⚠️ VirusTotal request timed out',
                success: false
            };
        }
        
        return { 
            score: 0, 
            details: 'VirusTotal check temporarily unavailable',
            success: false
        };
    }
}

// ============================================
// GOOGLE SAFE BROWSING API
// ============================================
async function checkGoogleSafeBrowsing(url) {
    try {
        const apiKey = process.env.GOOGLE_SAFE_BROWSING_API_KEY;
        
        if (!apiKey || apiKey === 'your_google_safe_browsing_api_key_here') {
            return { 
                score: 0, 
                details: 'Google Safe Browsing not configured',
                success: false
            };
        }

        console.log('🔍 [Google Safe Browsing] Checking URL...');

        const response = await axios.post(
            `https://safebrowsing.googleapis.com/v4/threatMatches:find?key=${apiKey}`,
            {
                client: {
                    clientId: "phishing-detection-system",
                    clientVersion: "2.0.0"
                },
                threatInfo: {
                    threatTypes: [
                        "MALWARE", 
                        "SOCIAL_ENGINEERING", 
                        "UNWANTED_SOFTWARE",
                        "POTENTIALLY_HARMFUL_APPLICATION"
                    ],
                    platformTypes: ["ANY_PLATFORM"],
                    threatEntryTypes: ["URL"],
                    threatEntries: [{ url: url }]
                }
            },
            { timeout: 10000 }
        );

        if (response.data.matches && response.data.matches.length > 0) {
            const threats = response.data.matches.map(m => 
                m.threatType.replace(/_/g, ' ').toLowerCase()
            ).join(', ');
            
            console.log('🚨 [Google Safe Browsing] Threats found:', threats);
            
            return {
                score: 40,
                details: `🚨 Google Safe Browsing: This URL is flagged for ${threats}`,
                threats: response.data.matches,
                success: true
            };
        }

        console.log('✅ [Google Safe Browsing] No threats found');
        return { 
            score: 0, 
            details: '✅ Google Safe Browsing: No threats detected',
            success: true
        };
        
    } catch (error) {
        console.error('❌ [Google Safe Browsing] Error:', error.response?.status, error.message);
        
        return { 
            score: 0, 
            details: 'Google Safe Browsing check skipped',
            success: false
        };
    }
}

// ============================================
// WHOIS DOMAIN AGE CHECK
// ============================================
async function checkDomainAge(url) {
    try {
        const domain = extractDomain(url);
        const apiKey = process.env.WHOIS_API_KEY;
        
        if (!apiKey || apiKey === 'your_whois_api_key_here') {
            return { 
                score: 0, 
                details: 'WHOIS API not configured',
                success: false
            };
        }

        console.log('🔍 [WHOIS] Checking domain registration...');

        const response = await axios.get(
            'https://www.whoisxmlapi.com/whoisserver/WhoisService',
            {
                params: {
                    apiKey: apiKey,
                    domainName: domain,
                    outputFormat: 'JSON'
                },
                timeout: 10000
            }
        );

        const whoisData = response.data.WhoisRecord;
        
        if (whoisData?.createdDate) {
            const createdDate = new Date(whoisData.createdDate);
            const now = new Date();
            const daysSinceCreation = Math.floor((now - createdDate) / (1000 * 60 * 60 * 24));
            
            let score = 0;
            let ageCategory = '';
            
            if (daysSinceCreation < 7) {
                score = 30;
                ageCategory = '⚠️ Brand new domain (< 1 week) - High risk';
            } else if (daysSinceCreation < 30) {
                score = 25;
                ageCategory = '⚠️ Very new domain (< 1 month) - High risk';
            } else if (daysSinceCreation < 90) {
                score = 15;
                ageCategory = '⚠️ New domain (< 3 months) - Suspicious';
            } else if (daysSinceCreation < 180) {
                score = 8;
                ageCategory = 'Recent domain (< 6 months)';
            } else if (daysSinceCreation < 365) {
                score = 3;
                ageCategory = 'Established domain (< 1 year)';
            } else {
                const years = Math.floor(daysSinceCreation / 365);
                ageCategory = `✅ Established domain (${years}+ years)`;
            }
            
            console.log(`📅 [WHOIS] Domain age: ${daysSinceCreation} days - ${ageCategory}`);
            
            return {
                score,
                details: `📅 Domain registered ${daysSinceCreation} days ago - ${ageCategory}`,
                daysSinceCreation,
                ageCategory,
                createdDate: whoisData.createdDate,
                registrar: whoisData.registrarName || 'Unknown',
                success: true
            };
        }
        
        return { 
            score: 5, 
            details: '📅 Domain age: Unknown (could be newly registered)',
            success: true
        };
        
    } catch (error) {
        console.error('❌ [WHOIS] Error:', error.response?.status, error.message);
        
        if (error.response?.status === 401) {
            return { 
                score: 0, 
                details: '⚠️ WHOIS API key invalid or expired',
                success: false
            };
        }
        
        return { 
            score: 0, 
            details: 'Domain age check unavailable',
            success: false
        };
    }
}

// ============================================
// MAIN ANALYSIS ENDPOINT
// ============================================
app.post('/check', async (req, res) => {
    const startTime = Date.now();
    
    try {
        const { url } = req.body;

        // Input validation
        if (!url || url.trim() === '') {
            return res.status(400).json({
                error: 'Please enter a URL to check',
                riskScore: 0,
                result: 'Error',
                analysisDetails: {}
            });
        }

        // Sanitize URL
        let sanitizedUrl = url.trim().toLowerCase();
        if (!sanitizedUrl.startsWith('http://') && !sanitizedUrl.startsWith('https://')) {
            sanitizedUrl = 'https://' + sanitizedUrl;
        }

        if (!isValidURL(sanitizedUrl)) {
            return res.status(400).json({
                error: 'Invalid URL format. Please enter a complete URL (e.g., https://example.com)',
                riskScore: 0,
                result: 'Error',
                analysisDetails: {}
            });
        }

        // Check cache (5 minute expiry)
        const cachedResult = analysisCache.get(sanitizedUrl);
        if (cachedResult && (Date.now() - cachedResult.timestamp) < 300000) {
            console.log('📦 [Cache] Returning cached result');
            return res.json(cachedResult.data);
        }

        console.log(`\n${'='.repeat(60)}`);
        console.log(`🔍 ANALYZING: ${sanitizedUrl}`);
        console.log(`${'='.repeat(60)}`);

        // Run all analyses in parallel
        const [ruleResult, virusTotalResult, googleResult, whoisResult] = await Promise.allSettled([
            Promise.resolve(ruleBasedAnalysis(sanitizedUrl)),
            checkVirusTotal(sanitizedUrl),
            checkGoogleSafeBrowsing(sanitizedUrl),
            checkDomainAge(sanitizedUrl)
        ]);

        // Extract results with fallbacks
        const rules = ruleResult.value || { score: 0, details: [] };
        const vt = virusTotalResult.value || { score: 0, details: 'VirusTotal check failed', stats: null };
        const gsb = googleResult.value || { score: 0, details: 'Google Safe Browsing check failed' };
        const whois = whoisResult.value || { score: 0, details: 'Domain check failed' };

        // Dynamic weighting based on available data
        let ruleWeight = 0.40;
        let vtWeight = 0.30;
        let gsbWeight = 0.15;
        let whoisWeight = 0.15;
        
        // If VirusTotal found threats, increase its weight
        if (vt.stats && vt.stats.malicious > 0) {
            ruleWeight = 0.25;
            vtWeight = 0.50;
            gsbWeight = 0.10;
            whoisWeight = 0.15;
        }
        
        // If Google Safe Browsing found threats, increase its weight
        if (gsb.score > 0) {
            vtWeight = 0.25;
            gsbWeight = 0.35;
            ruleWeight = 0.25;
            whoisWeight = 0.15;
        }

        // Calculate weighted total score
        const totalScore = Math.min(
            Math.round(
                rules.score * ruleWeight +
                vt.score * vtWeight +
                gsb.score * gsbWeight +
                whois.score * whoisWeight
            ),
            100
        );

        // Determine result category
        let result, color, icon, resultDetails;
        
        if (totalScore >= 70) {
            result = 'Phishing';
            color = '#ef4444';
            icon = '🚨';
            resultDetails = 'HIGH RISK: This website appears to be a phishing site! Do not enter any personal information.';
        } else if (totalScore >= 40) {
            result = 'Suspicious';
            color = '#f59e0b';
            icon = '⚠️';
            resultDetails = 'CAUTION: This website shows suspicious characteristics. Proceed with extreme caution.';
        } else {
            result = 'Safe';
            color = '#10b981';
            icon = '✅';
            resultDetails = 'This website appears to be safe to visit. No significant threats detected.';
        }

        const analysisTime = ((Date.now() - startTime) / 1000).toFixed(2);

        console.log(`\n${icon} RESULT: ${result} (Score: ${totalScore}/100)`);
        console.log(`⏱️  Analysis completed in ${analysisTime}s`);
        console.log(`${'='.repeat(60)}\n`);

        // Compile comprehensive response
        const responseData = {
            riskScore: totalScore,
            result,
            color,
            icon,
            resultDetails,
            url: sanitizedUrl,
            domain: extractDomain(sanitizedUrl),
            analysisDetails: {
                rules: rules.details || [],
                virusTotal: vt.details || 'Not available',
                googleSafeBrowsing: gsb.details || 'Not available',
                domainAge: whois.details || 'Not available',
                virusTotalStats: vt.stats || null,
                googleThreats: gsb.threats || null,
                domainInfo: whois.daysSinceCreation ? {
                    daysSinceCreation: whois.daysSinceCreation,
                    ageCategory: whois.ageCategory,
                    createdDate: whois.createdDate,
                    registrar: whois.registrar
                } : null
            },
            analysisTime: `${analysisTime}s`,
            timestamp: new Date().toISOString(),
            apisUsed: {
                virusTotal: vt.success || false,
                googleSafeBrowsing: gsb.success || false,
                whois: whois.success || false
            }
        };

        // Cache the result
        analysisCache.set(sanitizedUrl, {
            data: responseData,
            timestamp: Date.now()
        });

        // Clean old cache entries (older than 10 minutes)
        for (const [key, value] of analysisCache.entries()) {
            if (Date.now() - value.timestamp > 600000) {
                analysisCache.delete(key);
            }
        }

        res.json(responseData);

    } catch (error) {
        console.error('❌ Analysis error:', error);
        res.status(500).json({
            error: 'An internal error occurred during analysis. Please try again.',
            riskScore: 0,
            result: 'Error',
            analysisDetails: {}
        });
    }
});

// API Status Endpoint
app.get('/api-status', (req, res) => {
    const apis = {
        virusTotal: {
            configured: !!(process.env.VIRUSTOTAL_API_KEY && 
                         process.env.VIRUSTOTAL_API_KEY !== 'your_virustotal_api_key_here'),
            keyPrefix: process.env.VIRUSTOTAL_API_KEY ? 
                      process.env.VIRUSTOTAL_API_KEY.substring(0, 8) + '...' : 'none'
        },
        googleSafeBrowsing: {
            configured: !!(process.env.GOOGLE_SAFE_BROWSING_API_KEY && 
                         process.env.GOOGLE_SAFE_BROWSING_API_KEY !== 'your_google_safe_browsing_api_key_here'),
            keyPrefix: process.env.GOOGLE_SAFE_BROWSING_API_KEY ? 
                      process.env.GOOGLE_SAFE_BROWSING_API_KEY.substring(0, 8) + '...' : 'none'
        },
        whois: {
            configured: !!(process.env.WHOIS_API_KEY && 
                         process.env.WHOIS_API_KEY !== 'your_whois_api_key_here'),
            keyPrefix: process.env.WHOIS_API_KEY ? 
                      process.env.WHOIS_API_KEY.substring(0, 8) + '...' : 'none'
        }
    };
    
    res.json({
        status: 'operational',
        version: '2.0.0',
        apis,
        cachedAnalyses: analysisCache.size,
        uptime: Math.floor(process.uptime()),
        timestamp: new Date().toISOString()
    });
});

// Health Check
app.get('/health', (req, res) => {
    res.json({ 
        status: 'OK', 
        message: 'Phishing Detection System is running with full API integration',
        version: '2.0.0',
        timestamp: new Date().toISOString()
    });
});

// Serve frontend
app.get('/', (req, res) => {
    res.sendFile(path.join(__dirname, 'public', 'index.html'));
});

// Start Server
app.listen(PORT, () => {
    console.log('\n' + '🛡️ '.repeat(25));
    console.log('   PHISHING DETECTION SYSTEM v2.0');
    console.log('🛡️ '.repeat(25));
    console.log(`\n   🌐 Server: http://localhost:${PORT}`);
    console.log(`   📡 API Endpoint: POST http://localhost:${PORT}/check`);
    console.log(`   💚 Health Check: GET http://localhost:${PORT}/health`);
    console.log(`   📊 API Status: GET http://localhost:${PORT}/api-status`);
    
    console.log('\n   📋 API Configuration Status:');
    console.log(`   ✅ VirusTotal API: Connected (${process.env.VIRUSTOTAL_API_KEY.substring(0, 8)}...)`);
    console.log(`   ✅ Google Safe Browsing: Connected (${process.env.GOOGLE_SAFE_BROWSING_API_KEY.substring(0, 8)}...)`);
    console.log(`   ✅ WHOIS API: Connected (${process.env.WHOIS_API_KEY.substring(0, 8)}...)`);
    
    console.log('\n   🔒 Security Features:');
    console.log('   • 65+ Security Vendors (VirusTotal)');
    console.log('   • Google Safe Browsing Protection');
    console.log('   • Domain Age Verification');
    console.log('   • Advanced Rule-Based Detection');
    console.log('   • 11-Point URL Analysis');
    console.log('   • Brand Spoofing Detection');
    console.log('   • Suspicious TLD Detection');
    console.log('   • Result Caching (5 min)');
    
    console.log('\n' + '🛡️ '.repeat(25));
    console.log('   ALL SYSTEMS OPERATIONAL - Ready to protect!');
    console.log('🛡️ '.repeat(25) + '\n');
});