// Centralized Service Detection Engine
class ServiceDetectionEngine {
    constructor() {
        this.servicePatterns = this.initializeServicePatterns();
        this.vendorPatterns = this.initializeVendorPatterns();
    }

    // Use shared isDomainOrSubdomain from CommonUtils (prevents domain confusion attacks)
    isDomainOrSubdomain(target, domain) {
        return CommonUtils.isDomainOrSubdomain(target, domain);
    }

    // Initialize service patterns in a cleaner structure
    initializeServicePatterns() {
        return {
            email: {
                'Google Workspace': {
                    patterns: ['googlemail.com', 'google.com', 'gmail.com'],
                    mxPatterns: ['google', 'gmail'],
                    spfPatterns: ['include:_spf.google.com', 'include:spf.google.com'],
                    description: 'Email hosting and productivity suite'
                },
                'Microsoft 365': {
                    patterns: ['outlook.com', 'hotmail.com', 'microsoft.com'],
                    mxPatterns: ['outlook', 'hotmail', 'microsoft'],
                    spfPatterns: ['include:spf.protection.outlook.com', 'include:outlook.com'],
                    description: 'Email hosting and productivity suite'
                },
                'Zoho Mail': {
                    patterns: ['zoho.com'],
                    mxPatterns: ['zoho'],
                    spfPatterns: ['include:zoho.com', 'include:spf.zoho.com'],
                    description: 'Business email hosting'
                },
                'ProtonMail': {
                    patterns: ['protonmail.ch'],
                    mxPatterns: ['protonmail'],
                    spfPatterns: ['include:_spf.protonmail.ch'],
                    description: 'Secure email service'
                },
                'iCloud Mail': {
                    patterns: ['icloud.com', 'mail.icloud.com', 'icloudmailadmin.com'],
                    mxPatterns: ['icloud'],
                    spfPatterns: ['include:icloud.com'],
                    description: 'Apple iCloud email service'
                },
                'SendGrid': {
                    patterns: ['sendgrid.net'],
                    spfPatterns: ['include:sendgrid.net'],
                    description: 'Email delivery service'
                },
                'Mailgun': {
                    patterns: ['mailgun.org'],
                    spfPatterns: ['include:mailgun.org'],
                    description: 'Email API service'
                },
                'Amazon SES': {
                    patterns: ['amazonses.com'],
                    spfPatterns: ['include:amazonses.com'],
                    description: 'Email sending service'
                },
                'Proofpoint': {
                    patterns: ['pphosted.com', 'proofpoint.com'],
                    spfPatterns: ['include:pphosted.com', 'include:spf.pphosted.com'],
                    description: 'Email security and protection service'
                },
                'Mimecast': {
                    patterns: ['mimecast.com'],
                    spfPatterns: ['include:spf.mimecast.com'],
                    description: 'Email security and archiving service'
                },
                'Barracuda': {
                    patterns: ['barracuda.com', 'barracudacentral.org'],
                    spfPatterns: ['include:spf.barracuda.com'],
                    description: 'Email security and filtering service'
                },
                'Sophos': {
                    patterns: ['sophos.com'],
                    spfPatterns: ['include:spf.sophos.com'],
                    description: 'Email security and anti-spam service'
                }
            },
            cloud: {
                'Amazon AWS': {
                    patterns: ['amazonaws.com', 'aws.amazon.com', 'cloudfront.net', 'awsapprunner.com'],
                    cnamePatterns: ['amazonaws.com', 'cloudfront.net', 'awsapprunner.com'],
                    txtPatterns: ['amazonses:', 'amazonses='],
                    description: 'Cloud computing platform'
                },
                'Microsoft Azure': {
                    patterns: ['azurewebsites.net', 'azure.com', 'windows.net'],
                    cnamePatterns: ['azurewebsites.net', 'windows.net'],
                    txtPatterns: ['MS=', 'mscid=', 'mtc=', 'ReleaseWLIDNamespace'],
                    description: 'Cloud computing platform'
                },
                'Google Cloud Platform': {
                    patterns: ['googleusercontent.com', 'appspot.com', 'firebaseapp.com', 'web.app'],
                    cnamePatterns: ['googleusercontent.com', 'appspot.com', 'firebaseapp.com', 'web.app'],
                    txtPatterns: ['asuid=', 'firebase=', 'upspin='],
                    description: 'Cloud computing platform'
                },
                'Alibaba Cloud': {
                    patterns: ['aliyun.com', 'alibabacloud.com'],
                    txtPatterns: ['aliyun-site-verification'],
                    description: 'Cloud computing platform'
                },
                'Cloudflare': {
                    patterns: ['cloudflare.com', 'pages.dev'],
                    cnamePatterns: ['pages.dev'],
                    nsPatterns: ['cloudflare'],
                    txtPatterns: ['cloudflare-verify', 'cloudpiercer-verification'],
                    description: 'CDN, security services, and DNS management'
                },
                'Fastly': {
                    patterns: ['fastly.com', 'fastly.net'],
                    cnamePatterns: ['fastly'],
                    txtPatterns: ['fastly-domain-delegation-', 'fastly-domain-delegation='],
                    description: 'Edge cloud platform'
                },
                'Akamai': {
                    patterns: ['akamai.com', 'akamaiedge.net'],
                    txtPatterns: ['cloudpiercer-verification'],
                    description: 'Content delivery network'
                },
                'Heroku': {
                    patterns: ['herokuapp.com'],
                    cnamePatterns: ['herokuapp.com'],
                    txtPatterns: ['heroku-domain-verification'],
                    description: 'Application hosting platform'
                },
                'Vercel': {
                    patterns: ['vercel.app', 'vercel.com'],
                    cnamePatterns: ['vercel.app'],
                    txtPatterns: ['vercel-domain-verification='],
                    description: 'Deployment platform'
                },
                'Netlify': {
                    patterns: ['netlify.app', 'netlify.com'],
                    cnamePatterns: ['netlify.app'],
                    txtPatterns: ['netlify-verification='],
                    description: 'Site hosting platform'
                },
                'DigitalOcean': {
                    patterns: ['ondigitalocean.app', 'digitalocean.com'],
                    cnamePatterns: ['ondigitalocean.app'],
                    description: 'Cloud infrastructure platform'
                },
                'Linode': {
                    patterns: ['linode.com', 'linodeobjects.com'],
                    cnamePatterns: ['linode.com'],
                    description: 'Cloud infrastructure platform'
                },
                'Hetzner': {
                    patterns: ['hetzner.cloud', 'hetzner.com'],
                    cnamePatterns: ['hetzner.cloud'],
                    description: 'Cloud infrastructure platform'
                },
                'GitHub': {
                    patterns: ['github.io', 'github.com'],
                    cnamePatterns: ['github.io'],
                    txtPatterns: ['github-verification='],
                    description: 'Code hosting and collaboration'
                },
                'GitLab Pages': {
                    patterns: ['gitlab.io'],
                    cnamePatterns: ['gitlab.io'],
                    description: 'Static site hosting'
                },
                'Render': {
                    patterns: ['render.com', 'onrender.com'],
                    cnamePatterns: ['onrender.com'],
                    description: 'Cloud application platform'
                },
                'Fly.io': {
                    patterns: ['fly.dev', 'fly.io'],
                    cnamePatterns: ['fly.dev', 'fly.io'],
                    description: 'Application deployment platform'
                },
                'CloudBees': {
                    patterns: ['cloudbees.com'],
                    txtPatterns: ['cloudbees-domain-verification:'],
                    description: 'CI/CD and DevOps platform'
                },
                'cloudControl': {
                    patterns: ['cloudcontrol.com'],
                    txtPatterns: ['cloudControl-verification:'],
                    description: 'Platform as a Service'
                },
                // H6: Additional CI/CD and DevOps services
                'CircleCI': {
                    patterns: ['circleci.com'],
                    txtPatterns: ['circleci-domain-verification'],
                    cnamePatterns: ['circleci.com'],
                    description: 'Continuous integration and delivery platform'
                },
                'GitLab': {
                    patterns: ['gitlab.com'],
                    txtPatterns: ['gitlab-pages-verification-code=', 'gitlab-verification='],
                    cnamePatterns: ['gitlab.io', 'gitlab.com'],
                    description: 'DevOps platform with built-in CI/CD'
                },
                'Jenkins': {
                    patterns: ['jenkins.io'],
                    txtPatterns: ['jenkins-verification'],
                    description: 'Open source automation server'
                },
                'Travis CI': {
                    patterns: ['travis-ci.com', 'travis-ci.org'],
                    txtPatterns: ['travis-ci-domain-verification'],
                    description: 'Continuous integration service'
                },
                'Bitbucket Pipelines': {
                    patterns: ['bitbucket.io', 'bitbucket.org'],
                    txtPatterns: ['atlassian-domain-verification'],
                    cnamePatterns: ['bitbucket.io'],
                    description: 'Git repository hosting with CI/CD'
                }
            },
            analytics: {
                'Google Analytics': {
                    patterns: ['google-analytics.com', 'googletagmanager.com'],
                    txtPatterns: ['google-site-verification'],
                    description: 'Web analytics tracking'
                },
                'Facebook Pixel': {
                    patterns: ['facebook.com'],
                    txtPatterns: ['facebook-domain-verification'],
                    description: 'Social media tracking'
                },
                'Adobe Analytics': {
                    patterns: ['adobe.com'],
                    txtPatterns: ['adobe-domain-verification', 'adobe-sign-verification'],
                    description: 'Adobe analytics and marketing tools'
                },
                'Mixpanel': {
                    patterns: ['mixpanel.com'],
                    txtPatterns: ['mixpanel-domain-verify'],
                    description: 'Product analytics platform'
                },
                'Hotjar': {
                    patterns: ['hotjar.com'],
                    txtPatterns: ['hotjar-site-verification'],
                    description: 'User behavior analytics and heatmaps'
                },
                'Segment': {
                    patterns: ['segment.com'],
                    txtPatterns: ['segment-site-verification'],
                    description: 'Customer data platform'
                }
            },
            security: {
                'Let\'s Encrypt': {
                    patterns: ['letsencrypt.org'],
                    txtPatterns: ['_acme-challenge', 'letsencrypt'],
                    description: 'SSL certificate provider'
                },
                'GlobalSign': {
                    patterns: ['globalsign.com'],
                    txtPatterns: ['_globalsign-domain-verification', 'globalsign-domain-verification', 'globalsign-smime-dv'],
                    description: 'SSL certificate authority'
                },
                'DigiCert': {
                    patterns: ['digicert.com'],
                    txtPatterns: ['Digicert=', 'QuoVadis='],
                    description: 'SSL certificate authority'
                },
                'Entrust': {
                    patterns: ['entrust.com'],
                    txtPatterns: ['Entrust:'],
                    description: 'SSL certificate authority'
                },
                'SwissSign': {
                    patterns: ['swisssign.com'],
                    txtPatterns: ['swisssign-check'],
                    description: 'Swiss SSL certificate authority'
                },
                'NetLock': {
                    patterns: ['netlock.hu'],
                    txtPatterns: ['_netlock='],
                    description: 'Certificate authority'
                },
                'T-Systems': {
                    patterns: ['t-systems.com'],
                    txtPatterns: ['_telesec-domain-validation'],
                    description: 'Certificate authority'
                },
                'Cloudflare': {
                    patterns: ['cloudflare.com'],
                    txtPatterns: ['cloudflare-verify', 'cloudflare-domain-verification'],
                    description: 'Security and performance services'
                },
                'HackerOne': {
                    patterns: ['hackerone.com'],
                    txtPatterns: ['hackerone-verification'],
                    description: 'Bug bounty and vulnerability disclosure platform'
                },
                'Bugcrowd': {
                    patterns: ['bugcrowd.com'],
                    txtPatterns: ['bugcrowd-verification'],
                    description: 'Bug bounty and security platform'
                },
                'Keybase': {
                    patterns: ['keybase.io'],
                    txtPatterns: ['keybase-site-verification'],
                    description: 'Identity verification and secure messaging'
                },
                'Have I Been Pwned': {
                    patterns: ['haveibeenpwned.com'],
                    txtPatterns: ['have-i-been-pwned-verification'],
                    description: 'Data breach notification service'
                },
                'Detectify': {
                    patterns: ['detectify.com'],
                    txtPatterns: ['detectify-verification'],
                    description: 'Website security scanner'
                },
                'Probely': {
                    patterns: ['probely.com'],
                    txtPatterns: ['Probe.ly:'],
                    description: 'Web application security scanner'
                },
                'Tinfoil Security': {
                    patterns: ['tinfoilsecurity.com'],
                    txtPatterns: ['tinfoil-site-verification'],
                    description: 'Application security testing'
                },
                'Sophos': {
                    patterns: ['sophos.com'],
                    txtPatterns: ['sophos-domain-verification'],
                    description: 'Cybersecurity and endpoint protection'
                },
                'Barracuda': {
                    patterns: ['barracuda.com'],
                    txtPatterns: ['bvm-site-verification'],
                    description: 'Email security and data protection'
                },
                'OneTrust': {
                    patterns: ['onetrust.com'],
                    txtPatterns: ['onetrust-domain-verification'],
                    description: 'Privacy and data governance platform'
                },
                'Wiz': {
                    patterns: ['wiz.io'],
                    txtPatterns: ['wiz-domain-verification'],
                    description: 'Cloud security platform'
                },
                'SpyCloud': {
                    patterns: ['spycloud.com'],
                    txtPatterns: ['spycloud-domain-verification'],
                    description: 'Account takeover prevention'
                },
                'KnowBe4': {
                    patterns: ['knowbe4.com'],
                    txtPatterns: ['knowbe4-site-verification'],
                    description: 'Security awareness training'
                },
                'LastPass': {
                    patterns: ['lastpass.com'],
                    txtPatterns: ['lastpass-verification-code'],
                    description: 'Password management'
                },
                'Brave Browser': {
                    patterns: ['brave.com'],
                    txtPatterns: ['brave-ledger-verification'],
                    description: 'Privacy-focused web browser'
                },
                'Proton': {
                    patterns: ['proton.me', 'protonmail.com'],
                    txtPatterns: ['protonmail-verification'],
                    description: 'Encrypted email and VPN services'
                }
            },
            marketing: {
                'HubSpot': {
                    patterns: ['hubspot.com', 'hs-sites.com'],
                    txtPatterns: ['hubspot-developer-verification', 'hubspot-site-verification'],
                    description: 'Marketing automation and CRM platform'
                },
                'Salesforce': {
                    patterns: ['salesforce.com', 'force.com'],
                    txtPatterns: ['pardot_', 'pardot-domain-verification', 'SFMC-'],
                    description: 'CRM and marketing automation'
                },
                'Mailchimp': {
                    patterns: ['mailchimp.com'],
                    txtPatterns: ['mailchimp='],
                    description: 'Email marketing platform'
                },
                'Sendinblue': {
                    patterns: ['sendinblue.com'],
                    txtPatterns: ['sendinblue-code:', 'Sendinblue-code:'],
                    description: 'Email marketing platform'
                },
                'Mailgun': {
                    patterns: ['mailgun.org'],
                    txtPatterns: ['mailjet-domain-validation'],
                    description: 'Email API service'
                },
                'Mailjet': {
                    patterns: ['mailjet.com'],
                    txtPatterns: ['mailjet-domain-validation'],
                    description: 'Email delivery service'
                },
                'Mailigen': {
                    patterns: ['mailigen.com'],
                    txtPatterns: ['mailigen-site-verification'],
                    description: 'Email marketing automation'
                },
                'EMMA': {
                    patterns: ['myemma.com'],
                    txtPatterns: ['e2ma-verification:'],
                    description: 'Email marketing platform'
                },
                'FeedBlitz': {
                    patterns: ['feedblitz.com'],
                    txtPatterns: ['blitz='],
                    description: 'Email marketing and RSS'
                },
                'Acumbamail': {
                    patterns: ['acumbamail.com'],
                    txtPatterns: ['Acumbamail-domain-verification='],
                    description: 'Email marketing platform'
                },
                'Intercom': {
                    patterns: ['intercom.io'],
                    txtPatterns: ['intercom-domain-verify'],
                    description: 'Customer messaging platform'
                },
                'Zendesk': {
                    patterns: ['zendesk.com'],
                    txtPatterns: ['zendeskverification=', 'zendesk-verification'],
                    description: 'Customer support platform'
                },
                'Typeform': {
                    patterns: ['typeform.com'],
                    txtPatterns: ['typeform-site-verification'],
                    description: 'Online form and survey builder'
                },
                'Drift': {
                    patterns: ['drift.com'],
                    txtPatterns: ['drift-domain-verification'],
                    description: 'Conversational marketing platform'
                },
                'Segment': {
                    patterns: ['segment.com'],
                    txtPatterns: ['segment-domain-verification', 'segment-site-verification'],
                    description: 'Customer data platform'
                },
                'Pendo': {
                    patterns: ['pendo.io'],
                    txtPatterns: ['pendo-domain-verification'],
                    description: 'Product analytics and guidance'
                },
                'Anodot': {
                    patterns: ['anodot.com'],
                    txtPatterns: ['anodot-domain-verification'],
                    description: 'AI-powered analytics'
                },
                'Botify': {
                    patterns: ['botify.com'],
                    txtPatterns: ['botify-site-verification'],
                    description: 'SEO platform'
                },
                'Ahrefs': {
                    patterns: ['ahrefs.com'],
                    txtPatterns: ['ahrefs-site-verification_'],
                    description: 'SEO tools and resources'
                }
            },
            social: {
                'Twitter': {
                    patterns: ['twitter.com'],
                    txtPatterns: ['twitter-domain-verification'],
                    description: 'Social media platform verification'
                },
                'LinkedIn': {
                    patterns: ['linkedin.com'],
                    txtPatterns: ['linkedin-domain-verification'],
                    description: 'Professional networking platform verification'
                },
                'Pinterest': {
                    patterns: ['pinterest.com'],
                    txtPatterns: ['pinterest-site-verification'],
                    description: 'Visual discovery platform verification'
                },
                'Instagram': {
                    patterns: ['instagram.com'],
                    txtPatterns: ['instagram-domain-verification'],
                    description: 'Social media platform verification'
                },
                'TikTok': {
                    patterns: ['tiktok.com'],
                    txtPatterns: ['tiktok-domain-verification'],
                    description: 'Short-form video platform verification'
                },
                'YouTube': {
                    patterns: ['youtube.com'],
                    txtPatterns: ['youtube-domain-verification'],
                    description: 'Video platform verification'
                },
                'Bluesky': {
                    patterns: ['bsky.app', 'atproto.com'],
                    txtPatterns: ['_atproto'],
                    description: 'Decentralized social network (AT Protocol)'
                },
                'Mastodon': {
                    patterns: ['mastodon.social', 'joinmastodon.org'],
                    txtPatterns: ['mastodon-verification'],
                    description: 'Decentralized social network verification'
                }
            },
            payments: {
                'Stripe': {
                    patterns: ['stripe.com'],
                    txtPatterns: ['stripe-verification='],
                    description: 'Payment processing platform'
                },
                'PayPal': {
                    patterns: ['paypal.com'],
                    txtPatterns: ['paypal-domain-verification'],
                    description: 'Digital payment platform'
                },
                'Square': {
                    patterns: ['squareup.com'],
                    txtPatterns: ['square-verification='],
                    description: 'Payment processing and business tools'
                },
                // H6: Additional payment services
                'Adyen': {
                    patterns: ['adyen.com'],
                    txtPatterns: ['adyen-verification', 'adyen-domain-verification'],
                    description: 'Global payment platform'
                },
                'Braintree': {
                    patterns: ['braintree.com', 'braintreegateway.com'],
                    txtPatterns: ['braintree-verification'],
                    description: 'Payment gateway (PayPal)'
                },
                'Klarna': {
                    patterns: ['klarna.com'],
                    txtPatterns: ['klarna-site-verification'],
                    description: 'Buy now, pay later service'
                },
                'Mollie': {
                    patterns: ['mollie.com'],
                    txtPatterns: ['mollie-site-verification'],
                    description: 'European payment service provider'
                },
                'Shopify': {
                    patterns: ['shopify.com', 'myshopify.com'],
                    txtPatterns: ['shopify-verification-code='],
                    description: 'E-commerce platform'
                }
            },
            enterprise_software: {
                'Cisco': {
                    patterns: ['cisco.com', 'webex.com'],
                    txtPatterns: ['cisco-ci-domain-verification', 'cisco-ci-domain-verification=', 'cisco-site-verification=', 'ciscocidomainverification=', 'webexdomainverification.', 'webexdomainverification='],
                    description: 'Enterprise networking and collaboration'
                },
                'Citrix': {
                    patterns: ['citrix.com'],
                    txtPatterns: ['citrix-verification-code=', 'citrix.mobile.ads.otp='],
                    description: 'Enterprise application delivery'
                },
                'Docker': {
                    patterns: ['docker.com'],
                    txtPatterns: ['docker-verification='],
                    description: 'Container platform'
                },
                'MongoDB': {
                    patterns: ['mongodb.com'],
                    txtPatterns: ['mongodb-site-verification='],
                    description: 'Database platform'
                },
                'Dynatrace': {
                    patterns: ['dynatrace.com'],
                    txtPatterns: ['Dynatrace-site-verification='],
                    description: 'Application performance monitoring'
                },
                'ThousandEyes': {
                    patterns: ['thousandeyes.com'],
                    txtPatterns: ['thousandeyes:'],
                    description: 'Network intelligence platform'
                },
                'Broadcom': {
                    patterns: ['broadcom.com'],
                    txtPatterns: ['OSIAGENTREGURL='],
                    description: 'Enterprise software and semiconductors'
                },
                'TeamViewer': {
                    patterns: ['teamviewer.com'],
                    txtPatterns: ['teamviewer-sso-verification='],
                    description: 'Remote access and support software'
                },
                'LogMeIn/GoTo': {
                    patterns: ['logmein.com', 'goto.com'],
                    txtPatterns: ['logmein-domain-confirmation', 'logmein-verification-code='],
                    description: 'Remote access and collaboration'
                },
                'Suitable Technologies': {
                    patterns: ['suitabletech.com'],
                    txtPatterns: ['beam-verification='],
                    description: 'Telepresence robots'
                },
                'Sage/Intacct': {
                    patterns: ['sage.com', 'intacct.com'],
                    txtPatterns: ['intacct-esk='],
                    description: 'Financial management software'
                },
                'LINE WORKS': {
                    patterns: ['lineworks.com'],
                    txtPatterns: ['worksmobile-certification='],
                    description: 'Business communication platform'
                }
            },
            development_tools: {
                'Postman': {
                    patterns: ['postman.com'],
                    txtPatterns: ['postman-domain-verification='],
                    description: 'API development and testing'
                },
                'Cursor': {
                    patterns: ['cursor.sh'],
                    txtPatterns: ['cursor-domain-verification='],
                    description: 'AI-powered code editor'
                },
                'OpenAI': {
                    patterns: ['openai.com'],
                    txtPatterns: ['openai-domain-verification='],
                    description: 'AI research and deployment'
                },
                'Gitpod': {
                    patterns: ['gitpod.io'],
                    txtPatterns: ['gitpod-verification'],
                    description: 'Cloud development environment'
                },
                'Sonatype': {
                    patterns: ['sonatype.com'],
                    txtPatterns: ['OSSRH-', 'sonatype='],
                    description: 'Software supply chain management'
                },
                'Loader.io': {
                    patterns: ['loader.io'],
                    txtPatterns: ['loaderio='],
                    description: 'Load testing service'
                },
                'Loadmill': {
                    patterns: ['loadmill.com'],
                    txtPatterns: ['loadmill-challenge='],
                    description: 'API load testing'
                },
                'Zapier': {
                    patterns: ['zapier.com'],
                    txtPatterns: ['zapier-domain-verification-challenge='],
                    description: 'Workflow automation'
                },
                // H6: Additional workflow automation services
                'Make (Integromat)': {
                    patterns: ['make.com', 'integromat.com'],
                    txtPatterns: ['make-domain-verification', 'integromat-domain-verification'],
                    description: 'Workflow automation and integration platform'
                },
                'Tray.io': {
                    patterns: ['tray.io'],
                    txtPatterns: ['tray-domain-verification'],
                    description: 'Enterprise automation platform'
                },
                'n8n': {
                    patterns: ['n8n.io', 'n8n.cloud'],
                    txtPatterns: ['n8n-domain-verification'],
                    description: 'Workflow automation tool'
                },
                'Workato': {
                    patterns: ['workato.com'],
                    txtPatterns: ['workato-domain-verification'],
                    description: 'Enterprise automation platform'
                },
                'Twilio': {
                    patterns: ['twilio.com'],
                    txtPatterns: ['twilio-domain-verification='],
                    description: 'Communications platform'
                }
            },
            mobile_device_management: {
                'Ivanti': {
                    patterns: ['ivanti.com'],
                    txtPatterns: ['android-enroll=', 'android-mdm-enroll=', 'iOS-enroll'],
                    description: 'IT asset management and MDM'
                }
            },
            domain_services: {
                'GoDaddy': {
                    patterns: ['godaddy.com'],
                    txtPatterns: ['godaddyverification=', 'DZC:'],
                    description: 'Domain registrar and hosting'
                },
                'Fujitsu/Nifty': {
                    patterns: ['nifty.com'],
                    txtPatterns: ['nifty-dns-verify:'],
                    description: 'Cloud and domain services'
                },
                'Nethely': {
                    patterns: ['nethely.hu'],
                    txtPatterns: ['nethely-dvc:'],
                    description: 'Domain and hosting services'
                },
                'LaunchPad Cloud': {
                    patterns: ['launchpadcloud.com'],
                    txtPatterns: ['LDLAUNCHPAD='],
                    description: 'Cloud hosting services'
                },
                'bHosted.nl': {
                    patterns: ['bhosted.nl'],
                    txtPatterns: ['http://www.bhosted.nl:'],
                    description: 'Web hosting services'
                },
                'OSTR': {
                    patterns: ['ostr.io'],
                    txtPatterns: ['ostrio-domain:'],
                    description: 'Web infrastructure'
                }
            },
            asian_platforms: {
                'VK (VKontakte)': {
                    patterns: ['vk.com'],
                    txtPatterns: ['mailru-verification', 'mailru-verification='],
                    description: 'Russian social network'
                },
                'Yandex': {
                    patterns: ['yandex.ru', 'yandex.com'],
                    txtPatterns: ['yandex-verification='],
                    description: 'Russian search engine and services'
                },
                'Yahoo Japan': {
                    patterns: ['yahoo.co.jp'],
                    txtPatterns: ['yahoo-verification-key='],
                    description: 'Japanese web services'
                },
                'Daum': {
                    patterns: ['daum.net'],
                    txtPatterns: ['daum-verification:'],
                    description: 'Korean web portal'
                },
                'Openstat': {
                    patterns: ['openstat.ru'],
                    txtPatterns: ['openstat-verification='],
                    description: 'Russian analytics service'
                }
            },
            other_services: {
                'Ionix': {
                    patterns: ['ionix.io'],
                    txtPatterns: ['adstxt-domain-verification='],
                    description: 'External attack surface management'
                },
                'Inumbo': {
                    patterns: ['inumbo.com'],
                    txtPatterns: ['inumbo-verification='],
                    description: 'Domain monitoring service'
                },
                'Fortifi': {
                    patterns: ['fortifi.com'],
                    txtPatterns: ['fortifi-domain-verification='],
                    description: 'Business platform'
                },
                'Apple': {
                    patterns: ['apple.com'],
                    txtPatterns: ['apple-domain-verification='],
                    description: 'Consumer electronics and services'
                },
                'Adobe': {
                    patterns: ['adobe.com'],
                    txtPatterns: ['adobe-idp-site-verification=', 'adobe-sign-verification=', 'adobe-domain-verification'],
                    description: 'Creative and document software'
                },
                'Meta/Facebook/Workplace': {
                    patterns: ['facebook.com', 'workplace.com'],
                    txtPatterns: ['facebook-domain-verification=', 'workplace-domain-verification='],
                    description: 'Social media and collaboration'
                },
                'Bookry/wmail': {
                    patterns: ['bookry.com'],
                    txtPatterns: ['wmail-verification:'],
                    description: 'Email services'
                },
                'Electronic Arts': {
                    patterns: ['ea.com'],
                    txtPatterns: ['ulogin-verification:'],
                    description: 'Video game company'
                },
                'Digital Point': {
                    patterns: ['digitalpoint.com'],
                    txtPatterns: ['digitalpoint-site-verify:'],
                    description: 'Web development community'
                },
                'Krisp': {
                    patterns: ['krisp.ai'],
                    txtPatterns: ['krisp-domain-verification='],
                    description: 'AI-powered noise cancellation'
                },
                'uWSGI': {
                    patterns: ['uwsgi.it'],
                    txtPatterns: ['uwsgi:'],
                    description: 'Application server'
                }
            },
            monitoring: {
                'Pingdom': {
                    patterns: ['pingdom.com'],
                    txtPatterns: ['pingdom-verification'],
                    description: 'Website monitoring and performance'
                },
                'New Relic': {
                    patterns: ['newrelic.com'],
                    txtPatterns: ['newrelic-domain-verification'],
                    description: 'Application performance monitoring'
                },
                'StatusPage': {
                    patterns: ['statuspage.io'],
                    txtPatterns: ['statuspage-domain-verification', 'status-page-domain-verification'],
                    description: 'Status page and incident communication'
                },
                'DataDog': {
                    patterns: ['datadoghq.com'],
                    txtPatterns: ['datadog-domain-verification'],
                    cnamePatterns: ['datadoghq.com', 'datadoghq.eu'],
                    description: 'Infrastructure monitoring and analytics'
                },
                'Site24x7/Zoho': {
                    patterns: ['site24x7.com', 'zoho.com'],
                    txtPatterns: ['site24x7-domain-verification=', 'zoho-verification='],
                    description: 'Website and server monitoring'
                },
                // H4: Additional Observability/Monitoring Services
                'Splunk': {
                    patterns: ['splunk.com', 'splunkcloud.com'],
                    txtPatterns: ['splunk-domain-verification', 'splunk-site-verification'],
                    cnamePatterns: ['splunkcloud.com', 'splunk.com'],
                    description: 'Data platform for security and observability'
                },
                'PagerDuty': {
                    patterns: ['pagerduty.com'],
                    txtPatterns: ['pagerduty-domain-verification', 'pagerduty-site-verification'],
                    cnamePatterns: ['pagerduty.com'],
                    description: 'Incident management and response platform'
                },
                'Grafana Cloud': {
                    patterns: ['grafana.net', 'grafana.com'],
                    txtPatterns: ['grafana-domain-verification'],
                    cnamePatterns: ['grafana.net', 'grafana.com'],
                    description: 'Observability platform for metrics, logs, and traces'
                },
                'Opsgenie': {
                    patterns: ['opsgenie.com'],
                    txtPatterns: ['opsgenie-domain-verification'],
                    cnamePatterns: ['opsgenie.com'],
                    description: 'Alert and incident management'
                }
            },
            productivity: {
                'Slack': {
                    patterns: ['slack.com'],
                    txtPatterns: ['slack-domain-verification'],
                    description: 'Team communication platform'
                },
                'Microsoft 365': {
                    patterns: ['office.com', 'office365.com'],
                    txtPatterns: ['ms-office-verification', 'office365-domain-verification'],
                    description: 'Office productivity suite'
                },
                'Google Workspace': {
                    patterns: ['google.com', 'googledomains.com'],
                    txtPatterns: ['googleapps-domain-verification'],
                    description: 'Productivity and collaboration suite'
                },
                'Zoom': {
                    patterns: ['zoom.us'],
                    txtPatterns: ['ZOOM_verify_', 'zoom-domain-verification'],
                    description: 'Video conferencing platform'
                },
                'Atlassian': {
                    patterns: ['atlassian.com'],
                    txtPatterns: ['atlassian-domain-verification', 'status-page-domain-verification', 'statuspage-domain-verification'],
                    description: 'Development and collaboration tools'
                },
                'Notion': {
                    patterns: ['notion.so'],
                    txtPatterns: ['notion-domain-verification'],
                    description: 'Workspace and documentation platform'
                },
                'Miro': {
                    patterns: ['miro.com'],
                    txtPatterns: ['miro-verification'],
                    description: 'Online collaborative whiteboard'
                },
                'Airtable': {
                    patterns: ['airtable.com'],
                    txtPatterns: ['airtable-verification='],
                    description: 'Cloud collaboration service'
                },
                'Dropbox': {
                    patterns: ['dropbox.com'],
                    txtPatterns: ['dropbox-domain-verification='],
                    description: 'Cloud storage and file sharing'
                },
                'DocuSign': {
                    patterns: ['docusign.com'],
                    txtPatterns: ['docusign='],
                    description: 'Electronic signature platform'
                },
                'Loom': {
                    patterns: ['loom.com'],
                    txtPatterns: ['loom-site-verification='],
                    description: 'Video messaging platform'
                },
                'Monday.com': {
                    patterns: ['monday.com'],
                    txtPatterns: ['storiesonboard-verification'],
                    description: 'Work operating system'
                },
                'Smartsheet': {
                    patterns: ['smartsheet.com'],
                    txtPatterns: ['smartsheet-site-validation'],
                    description: 'Work management platform'
                },
                'Wrike': {
                    patterns: ['wrike.com'],
                    txtPatterns: ['wrike-verification'],
                    description: 'Project management software'
                },
                'Favro': {
                    patterns: ['favro.com'],
                    txtPatterns: ['favro-verification'],
                    description: 'Collaboration platform'
                },
                'Apperio': {
                    patterns: ['apperio.com'],
                    txtPatterns: ['apperio-domain-verification'],
                    description: 'Legal operations platform'
                },
                'Reachdesk': {
                    patterns: ['reachdesk.com'],
                    txtPatterns: ['reachdesk-verification'],
                    description: 'Gifting and direct mail platform'
                }
            },
            content: {
                'WordPress.com': {
                    patterns: ['wordpress.com'],
                    txtPatterns: ['wordpress-verification'],
                    description: 'Content management system'
                },
                'Ghost': {
                    patterns: ['ghost.io', 'ghost.org'],
                    txtPatterns: ['ghost-site-verification'],
                    description: 'Publishing platform'
                },
                'Medium': {
                    patterns: ['medium.com'],
                    txtPatterns: ['medium-domain-verification'],
                    description: 'Online publishing platform'
                },
                'Webflow': {
                    patterns: ['webflow.io'],
                    txtPatterns: ['webflow-verification='],
                    description: 'Website design and hosting platform'
                },
                'Canva': {
                    patterns: ['canva.com'],
                    txtPatterns: ['canva-site-verification'],
                    description: 'Graphic design platform'
                },
                'Dailymotion': {
                    patterns: ['dailymotion.com'],
                    txtPatterns: ['dailymotion-domain-verification'],
                    description: 'Video hosting platform'
                },
                'RebelMouse': {
                    patterns: ['rebelmouse.com'],
                    txtPatterns: ['rebelmouse='],
                    description: 'Content management and publishing'
                },
                'ClickFunnels': {
                    patterns: ['clickfunnels.com'],
                    txtPatterns: ['clickfunnels-domain-verification'],
                    description: 'Sales funnel builder'
                },
                'Perlu': {
                    patterns: ['perlu.com'],
                    txtPatterns: ['perlu-site-verification'],
                    description: 'Creator marketplace'
                }
            },
            communication: {
                'XMPP/Jabber Service': {
                    patterns: ['jabber.org', 'xmpp.org', 'conversations.im', 'prosody.im', 'ejabberd.im'],
                    cnamePatterns: ['jabber', 'xmpp', 'chat', 'im'],
                    txtPatterns: ['xmpp-verification', 'jabber-verification'],
                    description: 'XMPP/Jabber instant messaging service'
                },
                'Conversations.im': {
                    patterns: ['conversations.im'],
                    cnamePatterns: ['conversations'],
                    txtPatterns: ['conversations-verification'],
                    description: 'Popular XMPP service provider'
                },
                'Matrix Protocol': {
                    patterns: ['matrix.org'],
                    cnamePatterns: ['matrix'],
                    txtPatterns: ['matrix-verification'],
                    description: 'Matrix decentralized communication protocol'
                },
                'Discord': {
                    patterns: ['discord.com', 'discordapp.com'],
                    txtPatterns: ['discord-domain-verification'],
                    description: 'Voice and text communication platform'
                },
                'Telegram': {
                    patterns: ['telegram.org'],
                    txtPatterns: ['telegram-domain-verification'],
                    description: 'Instant messaging platform'
                }
            },
            web3: {
                'ENS (Ethereum Name Service)': {
                    patterns: ['ens.domains'],
                    txtPatterns: ['ens-domain-verification', '_ens'],
                    description: 'Ethereum domain name system'
                },
                'Unstoppable Domains': {
                    patterns: ['unstoppabledomains.com'],
                    txtPatterns: ['unstoppable-domain-verification'],
                    description: 'Blockchain-based domain system'
                },
                'IPFS': {
                    patterns: ['ipfs.io'],
                    txtPatterns: ['_ipfs', 'ipfs-hash'],
                    description: 'InterPlanetary File System content addressing'
                },
                'Arweave': {
                    patterns: ['arweave.org'],
                    txtPatterns: ['_arweave', 'arweave-verification'],
                    description: 'Permanent data storage network'
                }
            },
            dns: {
                'GoDaddy DNS': {
                    patterns: ['godaddy.com'],
                    nsPatterns: ['godaddy.com', 'domaincontrol.com'],
                    soaPatterns: ['godaddy.com', 'domaincontrol.com'],
                    description: 'Domain registration and DNS management'
                },
                'Namecheap DNS': {
                    patterns: ['namecheap.com'],
                    nsPatterns: ['namecheap.com'],
                    soaPatterns: ['namecheap.com'],
                    description: 'Domain registration and DNS management'
                },
                'Google Domains': {
                    patterns: ['domains.google'],
                    nsPatterns: ['domains.google'],
                    soaPatterns: ['domains.google'],
                    description: 'Domain registration and DNS management'
                },
                'AWS Route 53': {
                    patterns: ['amazonaws.com'],
                    nsPatterns: ['awsdns'],
                    soaPatterns: ['awsdns', 'amazonaws.com'],
                    description: 'Amazon DNS service'
                },
                'Cloudflare DNS': {
                    patterns: ['cloudflare.com'],
                    nsPatterns: ['cloudflare'],
                    soaPatterns: ['cloudflare.com', 'cloudflare'],
                    description: 'CDN and DNS management services'
                },
                'DNS Made Easy': {
                    patterns: ['dnsmadeeasy.com'],
                    soaPatterns: ['dnsmadeeasy.com', 'dnsmadeeasy'],
                    description: 'Managed DNS service'
                },
                'Dyn (Oracle)': {
                    patterns: ['dyn.com', 'oracle.com'],
                    soaPatterns: ['dyn.com', 'dynect.net'],
                    description: 'Managed DNS and traffic management'
                },
                'Name.com': {
                    patterns: ['name.com'],
                    soaPatterns: ['name.com'],
                    description: 'Domain registration and DNS management'
                },
                'Hover': {
                    patterns: ['hover.com'],
                    soaPatterns: ['hover.com'],
                    description: 'Domain registration and DNS management'
                },
                '1&1 IONOS': {
                    patterns: ['ionos.com', '1and1.com'],
                    soaPatterns: ['ionos.com', '1and1.com'],
                    description: 'Domain registration and DNS management'
                },
                'Bluehost': {
                    patterns: ['bluehost.com'],
                    soaPatterns: ['bluehost.com'],
                    description: 'Web hosting and DNS management'
                },
                'HostGator': {
                    patterns: ['hostgator.com'],
                    soaPatterns: ['hostgator.com'],
                    description: 'Web hosting and DNS management'
                },
                'DigitalOcean DNS': {
                    patterns: ['digitalocean.com'],
                    soaPatterns: ['digitalocean.com'],
                    description: 'Cloud infrastructure DNS service'
                },
                'Vercel DNS': {
                    patterns: ['vercel.com'],
                    soaPatterns: ['vercel-dns.com'],
                    description: 'Deployment platform DNS'
                },
                'Netlify DNS': {
                    patterns: ['netlify.com'],
                    soaPatterns: ['netlify-dns.com'],
                    description: 'Site hosting platform DNS'
                }
            }
        };
    }

    // Initialize vendor patterns for ASN classification
    initializeVendorPatterns() {
        return {
            'Amazon AWS': /amazon|aws/i,
            'Microsoft Azure': /microsoft|azure/i,
            'Google Cloud Platform': /google|gcp/i,
            'Cloudflare': /cloudflare/i,
            'DigitalOcean': /digitalocean/i,
            'Linode': /linode/i,
            'Vultr': /vultr/i,
            'OVHcloud': /ovh/i,
            'Hetzner': /hetzner/i
        };
    }

    // Main service detection method - replaces all scattered detection methods
    detectServices(records, domainBeingAnalyzed = null) {
        const detectedServices = new Map();

        if (!records || typeof records !== 'object') {
            return [];
        }

        // Process each record type for service detection
        this.processRecordType(records.MX, 'mxPatterns', 'MX', detectedServices);
        this.processRecordType(records.SPF, 'spfPatterns', 'SPF', detectedServices);
        this.processRecordType(records.CNAME, 'cnamePatterns', 'CNAME', detectedServices);
        this.processRecordType(records.NS, 'nsPatterns', 'NS', detectedServices);
        
        // Process SOA records to detect DNS hosting providers
        if (records.SOA && domainBeingAnalyzed) {
            this.processSOARecords(records.SOA, detectedServices, domainBeingAnalyzed);
        }

        // Process CAA records to detect certificate authority trust relationships
        if (records.CAA && domainBeingAnalyzed) {
            this.processCAARecords(records.CAA, detectedServices, domainBeingAnalyzed);
        }

        // Process SRV records to detect service dependencies
        if (records.SRV && domainBeingAnalyzed) {
            this.processSRVRecords(records.SRV, detectedServices, domainBeingAnalyzed);
        }

        // Process TXT records for service detection (but exclude DNS policy records)
        if (records.TXT) {
            const filteredTXT = records.TXT.filter(record => {
                const data = record.data.toLowerCase();
                return !data.includes('v=dmarc1') && !data.includes('v=spf1');
            });
            this.processRecordType(filteredTXT, 'txtPatterns', 'TXT', detectedServices);
        }

        // Process DMARC records to detect third-party reporting services
        if (records.DMARC && domainBeingAnalyzed) {
            this.processDMARCRecords(records.DMARC, detectedServices, domainBeingAnalyzed);
        }

        // Process DKIM records to detect third-party email services
        if (records.DKIM && domainBeingAnalyzed) {
            this.processDKIMRecords(records.DKIM, detectedServices, domainBeingAnalyzed);
        }

        // Process SPF records to detect third-party email sending services from includes
        if (records.SPF && domainBeingAnalyzed) {
            this.processSPFIncludes(records.SPF, detectedServices, domainBeingAnalyzed);
        }

        // Note: DMARC and SPF policy records are now handled separately as DNS records

        return Array.from(detectedServices.values());
    }

    // Process DNS policy records (SPF, DMARC, etc.) separately from services
    processDNSRecords(records) {
        const dnsRecords = [];
        
        if (!records || typeof records !== 'object') {
            return dnsRecords;
        }

        // Process SPF records
        if (records.SPF) {
            for (const record of records.SPF) {
                const spfData = record.data;
                if (spfData.toLowerCase().includes('v=spf1')) {
                    dnsRecords.push({
                        type: 'SPF',
                        name: 'Sender Policy Framework',
                        description: 'Email authentication policy to prevent spoofing',
                        data: spfData,
                        record: record,
                        category: 'email-security'
                    });
                }
            }
        }

        // Process DMARC records
        if (records.DMARC) {
            for (const record of records.DMARC) {
                const dmarcData = record.data.toLowerCase();
                if (dmarcData.includes('v=dmarc1')) {
                    const dmarcInfo = this.parseDMARC(dmarcData);
                    dnsRecords.push({
                        type: 'DMARC',
                        name: 'Domain-based Message Authentication, Reporting & Conformance',
                        description: 'Email authentication and reporting policy',
                        data: record.data,
                        record: record,
                        category: 'email-security',
                        parsed: dmarcInfo
                    });
                }
            }
        }

        // Process DKIM records
        if (records.DKIM) {
            for (const record of records.DKIM) {
                const dkimInfo = record.parsedInfo || {};
                const serviceName = dkimInfo.possibleService ? 
                    dkimInfo.possibleService.name : 'Unknown Email Service';
                
                dnsRecords.push({
                    type: 'DKIM',
                    name: 'DomainKeys Identified Mail',
                    description: `Email authentication via cryptographic signatures (Selector: ${record.selector})`,
                    data: record.data,
                    record: record,
                    category: 'email-security',
                    parsed: {
                        selector: record.selector,
                        service: serviceName,
                        keyType: dkimInfo.keyType || 'RSA',
                        confidence: dkimInfo.possibleService?.confidence || 'unknown',
                        publicKeyPreview: dkimInfo.publicKey || 'Not found'
                    }
                });
            }
        }

        // Process other important TXT records (excluding SPF, DMARC, and DKIM)
        if (records.TXT) {
            for (const record of records.TXT) {
                const txtData = record.data.toLowerCase();
                
                // Skip SPF, DMARC, and DKIM records (already processed above)
                if (txtData.includes('v=spf1') || txtData.includes('v=dmarc1') || txtData.includes('v=dkim1')) {
                    continue;
                }
                
                // Look for other important DNS records
                if (txtData.includes('_domainkey')) {
                    dnsRecords.push({
                        type: 'DKIM-Key',
                        name: 'DKIM Public Key',
                        description: 'Public key for DKIM email authentication',
                        data: record.data,
                        record: record,
                        category: 'email-security'
                    });
                } else if (txtData.includes('-site-verification') || txtData.includes('-domain-verification')) {
                    // Generic site verification records
                    const serviceName = this.extractServiceFromVerification(record.data);
                    dnsRecords.push({
                        type: 'Site-Verification',
                        name: 'Domain Verification Record',
                        description: `Domain ownership verification for ${serviceName || 'third-party service'}`,
                        data: record.data,
                        record: record,
                        category: 'verification'
                    });
                } else if (txtData.includes('verification') || txtData.includes('verify')) {
                    // Other verification patterns
                    const serviceName = this.extractServiceFromVerification(record.data);
                    dnsRecords.push({
                        type: 'Verification',
                        name: 'Service Verification Record',
                        description: `Service verification for ${serviceName || 'unknown service'}`,
                        data: record.data,
                        record: record,
                        category: 'verification'
                    });
                } else if (txtData.startsWith('v=') && !txtData.includes('spf') && !txtData.includes('dmarc') && !txtData.includes('dkim')) {
                    // Generic versioned protocol records
                    dnsRecords.push({
                        type: 'Protocol-Record',
                        name: 'Versioned Protocol Record',
                        description: 'Structured protocol or service configuration record',
                        data: record.data,
                        record: record,
                        category: 'protocol'
                    });
                }
            }
        }

        // Process CAA records
        // Issue #16: skip DNSSEC meta records (RRSIG, type 46) bundled into
        // the CAA answer - only real CAA entries (or legacy entries without a
        // type field) become displayed records.
        if (records.CAA) {
            for (const record of records.CAA.filter(r => !r || !r.type || r.type === 257)) {
                const caaInfo = this.parseCAARecord(record.data) || {};
                const caName = this.identifyKnownCA(caaInfo.value) || caaInfo.value;
                
                dnsRecords.push({
                    type: 'CAA',
                    name: 'Certificate Authority Authorization',
                    description: `Certificate issuance authorization - ${caaInfo.tag === 'issue' ? 'Standard' : caaInfo.tag === 'issuewild' ? 'Wildcard' : 'Reporting'} record`,
                    data: record.data,
                    record: record,
                    category: 'certificate-security',
                    parsed: {
                        flags: caaInfo.flags || 0,
                        tag: caaInfo.tag || 'unknown',
                        authority: caName,
                        isKnownCA: !!this.identifyKnownCA(caaInfo.value)
                    }
                });
            }
        }

        // Process SRV records
        if (records.SRV) {
            for (const record of records.SRV) {
                const srvInfo = record.parsedInfo || {};
                
                dnsRecords.push({
                    type: 'SRV',
                    name: 'Service Discovery Record',
                    description: `Service discovery - ${srvInfo.description || 'Service location record'}`,
                    data: record.data,
                    record: record,
                    category: 'service-discovery',
                    parsed: {
                        service: srvInfo.service || 'unknown',
                        target: srvInfo.target || 'unknown',
                        port: srvInfo.port || 0,
                        priority: srvInfo.priority || 0,
                        weight: srvInfo.weight || 0,
                        serviceType: srvInfo.serviceType?.name || 'Unknown Service'
                    }
                });
            }
        }

        // Process SOA records
        if (records.SOA) {
            for (const record of records.SOA) {
                const soaInfo = this.parseSOARecord(record.data);
                
                dnsRecords.push({
                    type: 'SOA',
                    name: 'Start of Authority',
                    description: 'Zone authority and administrative information',
                    data: record.data,
                    record: record,
                    category: 'dns-configuration',
                    parsed: soaInfo || {
                        mname: 'Parse failed',
                        rname: 'Parse failed',
                        serial: 0,
                        refresh: 0,
                        retry: 0,
                        expire: 0,
                        minimum: 0
                    }
                });
            }
        }

        return dnsRecords;
    }

    // Process DKIM records to detect third-party email services
    processDKIMRecords(dkimRecords, detectedServices, domainBeingAnalyzed) {
        console.log(`🔍 Processing ${dkimRecords.length} DKIM records for domain: ${domainBeingAnalyzed}`);
        
        for (const record of dkimRecords) {
            const dkimInfo = record.parsedInfo || {};
            const possibleService = dkimInfo.possibleService;
            
            console.log(`📧 Checking DKIM record with selector '${record.selector}':`, possibleService);
            
            if (possibleService) {
                // This DKIM record indicates a third-party email service
                const serviceName = `${possibleService.name} (Email Service)`;
                const isHighConfidence = possibleService.confidence === 'high';
                const serviceDescription = isHighConfidence ? 
                    `Confirmed third-party email service - DKIM selector indicates ${possibleService.name}` :
                    `Possible third-party email service - DKIM selector suggests ${possibleService.name}`;
                
                console.log(`🚨 Found third-party email service: ${serviceName} (confidence: ${possibleService.confidence})`);
                
                this.addOrUpdateService(
                    detectedServices, 
                    serviceName, 
                    {
                        description: serviceDescription,
                        selector: record.selector,
                        keyType: dkimInfo.keyType || 'RSA',
                        confidence: possibleService.confidence,
                        isThirdParty: true,
                        isEmailService: true,
                        securityImplication: 'Email authentication handled by external service'
                    }, 
                    'email', 
                    record, 
                    'DKIM'
                );
            } else {
                // Unknown DKIM selector - could be custom or unrecognized service
                const serviceName = `Unknown Email Service (${record.selector})`;
                const serviceDescription = `DKIM record found with unrecognized selector - could indicate custom email setup or unknown third-party service`;
                
                console.log(`⚠️ Found unrecognized DKIM selector: ${record.selector}`);
                
                this.addOrUpdateService(
                    detectedServices, 
                    serviceName, 
                    {
                        description: serviceDescription,
                        selector: record.selector,
                        keyType: dkimInfo.keyType || 'RSA',
                        confidence: 'unknown',
                        isThirdParty: false, // Don't flag as third-party unless we know for sure
                        isEmailService: true,
                        securityImplication: 'Custom or unrecognized email authentication setup'
                    }, 
                    'email', 
                    record, 
                    'DKIM'
                );
            }
        }
    }

    // Process SPF records to detect third-party email sending services from includes
    processSPFIncludes(spfRecords, detectedServices, domainBeingAnalyzed) {
        console.log(`🔍 Processing ${spfRecords.length} SPF records for third-party includes`);
        
        // Known SPF include patterns and their services
        const spfIncludeServices = {
            'spf.protection.outlook.com': { name: 'Microsoft 365', description: 'Microsoft email sending' },
            'outlook.com': { name: 'Microsoft 365', description: 'Microsoft email sending' },
            '_spf.google.com': { name: 'Google Workspace', description: 'Google email sending' },
            'spf.google.com': { name: 'Google Workspace', description: 'Google email sending' },
            'sendgrid.net': { name: 'SendGrid', description: 'Transactional email service' },
            'mailgun.org': { name: 'Mailgun', description: 'Email API service' },
            'amazonses.com': { name: 'Amazon SES', description: 'AWS email sending service' },
            'spf.mandrillapp.com': { name: 'Mandrill', description: 'Mailchimp transactional email' },
            'servers.mcsv.net': { name: 'Mailchimp', description: 'Email marketing service' },
            'mailchimp.com': { name: 'Mailchimp', description: 'Email marketing service' },
            'pphosted.com': { name: 'Proofpoint', description: 'Email security service' },
            'spf.pphosted.com': { name: 'Proofpoint', description: 'Email security service' },
            'spf.mimecast.com': { name: 'Mimecast', description: 'Email security service' },
            'spf.barracuda.com': { name: 'Barracuda', description: 'Email security service' },
            'spf.sophos.com': { name: 'Sophos', description: 'Email security service' },
            'zoho.com': { name: 'Zoho Mail', description: 'Business email service' },
            'spf.zoho.com': { name: 'Zoho Mail', description: 'Business email service' },
            '_spf.protonmail.ch': { name: 'ProtonMail', description: 'Secure email service' },
            'icloud.com': { name: 'iCloud Mail', description: 'Apple email service' },
            'freshdesk.com': { name: 'Freshdesk', description: 'Customer support email' },
            'zendesk.com': { name: 'Zendesk', description: 'Customer support email' },
            'salesforce.com': { name: 'Salesforce', description: 'CRM email sending' },
            'hubspot.com': { name: 'HubSpot', description: 'Marketing automation email' },
            'intercom.io': { name: 'Intercom', description: 'Customer messaging platform' },
            'constantcontact.com': { name: 'Constant Contact', description: 'Email marketing' },
            'cmail19.com': { name: 'Campaign Monitor', description: 'Email marketing' },
            'cmail20.com': { name: 'Campaign Monitor', description: 'Email marketing' },
            'postmarkapp.com': { name: 'Postmark', description: 'Transactional email' },
            'sparkpostmail.com': { name: 'SparkPost', description: 'Email delivery service' },
            'mailjet.com': { name: 'Mailjet', description: 'Email delivery service' },
            'sendinblue.com': { name: 'Brevo (Sendinblue)', description: 'Marketing email service' },
            'aweber.com': { name: 'AWeber', description: 'Email marketing service' },
            'getresponse.com': { name: 'GetResponse', description: 'Email marketing service' },
            'klaviyo.com': { name: 'Klaviyo', description: 'E-commerce email marketing' },
            'drip.com': { name: 'Drip', description: 'E-commerce CRM' },
            'convertkit.com': { name: 'ConvertKit', description: 'Creator email marketing' },
            'activecampaign.com': { name: 'ActiveCampaign', description: 'Marketing automation' },
            'elasticemail.com': { name: 'Elastic Email', description: 'Email delivery service' },
            'socketlabs.com': { name: 'SocketLabs', description: 'Email delivery service' },
            'netcorecloud.com': { name: 'Netcore', description: 'Email marketing platform' },
            'pepipost.com': { name: 'Pepipost', description: 'Email delivery service' }
        };

        for (const record of spfRecords) {
            const spfData = record.data;
            
            // Extract all include: values
            const includeMatches = spfData.match(/include:([^\s;]+)/gi) || [];
            
            for (const match of includeMatches) {
                const includeDomain = match.replace(/include:/i, '').toLowerCase();
                
                // Check if it's a known service
                let serviceInfo = null;
                let matchedDomain = null;
                
                // Check for exact match first
                if (spfIncludeServices[includeDomain]) {
                    serviceInfo = spfIncludeServices[includeDomain];
                    matchedDomain = includeDomain;
                } else {
                    // Check for partial matches (e.g., xxx.sendgrid.net matches sendgrid.net)
                    for (const [knownDomain, info] of Object.entries(spfIncludeServices)) {
                        if (includeDomain.endsWith('.' + knownDomain) || includeDomain === knownDomain) {
                            serviceInfo = info;
                            matchedDomain = knownDomain;
                            break;
                        }
                    }
                }
                
                if (serviceInfo) {
                    // Known third-party email service
                    const serviceName = `${serviceInfo.name} (SPF Include)`;
                    console.log(`🚨 Found third-party SPF include: ${serviceName} (${includeDomain})`);
                    
                    this.addOrUpdateService(
                        detectedServices,
                        serviceName,
                        {
                            description: `${serviceInfo.description} - Email sending authorized via SPF include`,
                            includeDomain: includeDomain,
                            isThirdParty: true,
                            isEmailSender: true,
                            securityImplication: 'External service authorized to send email on behalf of domain'
                        },
                        'email',
                        record,
                        'SPF-Include'
                    );
                } else {
                    // Unknown SPF include - flag as potential third-party dependency
                    const serviceName = `Third-Party SPF Include (${includeDomain})`;
                    console.log(`⚠️ Found unknown SPF include: ${includeDomain}`);
                    
                    this.addOrUpdateService(
                        detectedServices,
                        serviceName,
                        {
                            description: `Unknown email sending service authorized via SPF - EXTERNAL DEPENDENCY`,
                            includeDomain: includeDomain,
                            isThirdParty: true,
                            isEmailSender: true,
                            securityImplication: 'Unknown external service authorized to send email on behalf of domain'
                        },
                        'email',
                        record,
                        'SPF-Include'
                    );
                }
            }
        }
    }

    // Process SOA records to detect DNS hosting providers
    processSOARecords(soaRecords, detectedServices, domainBeingAnalyzed) {
        if (!soaRecords || !Array.isArray(soaRecords) || soaRecords.length === 0) {
            return;
        }

        console.log(`🔍 Processing ${soaRecords.length} SOA record(s) for DNS hosting provider detection...`);

        for (const record of soaRecords) {
            const soaInfo = this.parseSOARecord(record.data);
            if (!soaInfo || !soaInfo.mname) {
                console.warn(`⚠️  Could not parse SOA record: ${record.data}`);
                continue;
            }

            const mname = soaInfo.mname.toLowerCase();
            console.log(`  📋 SOA MNAME (Primary Nameserver): ${soaInfo.mname}`);

            // Check all service categories for SOA patterns
            for (const [category, services] of Object.entries(this.servicePatterns)) {
                for (const [serviceName, serviceConfig] of Object.entries(services)) {
                    if (this.matchesPattern(mname, serviceConfig.soaPatterns)) {
                        console.log(`  ✅ Detected DNS hosting provider from SOA: ${serviceName} (MNAME: ${soaInfo.mname})`);
                        
                        // Create enhanced record with SOA details
                        const enhancedRecord = {
                            ...record,
                            subdomain: domainBeingAnalyzed || 'unknown',
                            soaInfo: soaInfo
                        };

                        this.addOrUpdateService(detectedServices, serviceName, serviceConfig, category, enhancedRecord, 'SOA');
                    }
                }
            }
        }
    }

    // Parse SOA record data
    // SOA format: MNAME RNAME SERIAL REFRESH RETRY EXPIRE MINIMUM
    parseSOARecord(soaData) {
        if (!soaData || typeof soaData !== 'string') {
            return null;
        }

        try {
            // SOA records are space-separated fields
            // Format: "ns1.example.com. admin.example.com. 2024010101 3600 600 604800 300"
            const parts = soaData.trim().split(/\s+/);
            
            if (parts.length < 7) {
                // Try alternative parsing if spaces don't work
                // Some DNS servers return SOA with different formatting
                const match = soaData.match(/^(\S+)\s+(\S+)\s+(\d+)\s+(\d+)\s+(\d+)\s+(\d+)\s+(\d+)/);
                if (match) {
                    let rname = match[2].replace(/\.$/, ''); // Remove trailing dot
                    // Convert first dot to @ for email format (e.g., "admin.example.com" -> "admin@example.com")
                    rname = rname.replace(/^([^.]+)\./, '$1@');
                    
                    return {
                        mname: match[1].replace(/\.$/, ''), // Remove trailing dot
                        rname: rname,
                        serial: parseInt(match[3], 10),
                        refresh: parseInt(match[4], 10),
                        retry: parseInt(match[5], 10),
                        expire: parseInt(match[6], 10),
                        minimum: parseInt(match[7], 10)
                    };
                }
                return null;
            }

            let rname = parts[1].replace(/\.$/, ''); // Remove trailing dot
            // Convert first dot to @ for email format
            rname = rname.replace(/^([^.]+)\./, '$1@');

            return {
                mname: parts[0].replace(/\.$/, ''), // Remove trailing dot
                rname: rname,
                serial: parseInt(parts[2], 10),
                refresh: parseInt(parts[3], 10),
                retry: parseInt(parts[4], 10),
                expire: parseInt(parts[5], 10),
                minimum: parseInt(parts[6], 10)
            };
        } catch (error) {
            console.warn(`Failed to parse SOA record: ${soaData}`, error);
            return null;
        }
    }

    // Process a specific record type against patterns
    processRecordType(records, patternType, recordType, detectedServices) {
        if (!records || !Array.isArray(records)) return;

        for (const record of records) {
            const recordData = record.data.toLowerCase();
            
            // Check all service categories
            for (const [category, services] of Object.entries(this.servicePatterns)) {
                for (const [serviceName, serviceConfig] of Object.entries(services)) {
                    if (this.matchesPattern(recordData, serviceConfig[patternType])) {
                        this.addOrUpdateService(detectedServices, serviceName, serviceConfig, category, record, recordType);
                    }
                }
            }
        }
    }

    // Check if record data matches any pattern
    matchesPattern(recordData, patterns) {
        if (!patterns || !Array.isArray(patterns)) return false;
        return patterns.some(pattern => recordData.includes(pattern.toLowerCase()));
    }

    // Add or update service in the detected services map
    addOrUpdateService(detectedServices, serviceName, serviceConfig, category, record, recordType) {
        const recordWithSubdomain = {
            ...record,
            subdomain: record.subdomain || record.name || 'unknown'
        };

        if (detectedServices.has(serviceName)) {
            const existingService = detectedServices.get(serviceName);
            existingService.records.push(recordWithSubdomain);
            if (!existingService.recordTypes.includes(recordType)) {
                existingService.recordTypes.push(recordType);
            }
        } else {
            detectedServices.set(serviceName, {
                name: serviceName,
                category: category,
                description: serviceConfig.description,
                records: [recordWithSubdomain],
                recordTypes: [recordType]
            });
        }
    }

    // Process DMARC records with special parsing
    processDMARCRecords(dmarcRecords, detectedServices, domainBeingAnalyzed) {
        console.log(`🔍 Processing ${dmarcRecords.length} DMARC records for domain: ${domainBeingAnalyzed}`);
        
        for (const record of dmarcRecords) {
            const dmarcData = record.data.toLowerCase();
            console.log(`📧 Checking DMARC record: ${dmarcData}`);
            
            if (dmarcData.includes('v=dmarc1')) {
                const dmarcInfo = this.parseDMARC(dmarcData);
                if (dmarcInfo) {
                    // Don't add DMARC as a service anymore - it goes to DNS records
                    // this.addOrUpdateService(detectedServices, 'DMARC', dmarcInfo, 'security', record, 'DMARC');
                }
                
                // Extract and detect third-party DMARC reporting services
                this.detectDMARCReportingServices(dmarcData, detectedServices, domainBeingAnalyzed, record);
            }
        }
    }

    // Parse DMARC record
    parseDMARC(dmarcData) {
        const policy = this.extractDMARCPolicy(dmarcData);
        const reporting = this.extractDMARCReporting(dmarcData);
        
        return {
            description: `Email authentication policy: ${policy}${reporting ? `, Reporting: ${reporting}` : ''}`,
            policy: policy,
            reporting: reporting,
            raw: dmarcData
        };
    }

    // Extract DMARC policy
    extractDMARCPolicy(dmarcData) {
        const policyMatch = dmarcData.match(/p=([^;]+)/i);
        if (policyMatch) {
            const policy = policyMatch[1].toLowerCase();
            switch (policy) {
                case 'none': return 'Monitor only (none)';
                case 'quarantine': return 'Quarantine suspicious emails';
                case 'reject': return 'Reject unauthorized emails';
                default: return `Policy: ${policy}`;
            }
        }
        return 'No policy specified';
    }

    // Extract DMARC reporting information
    extractDMARCReporting(dmarcData) {
        const reporting = [];
        
        const ruaMatch = dmarcData.match(/rua=mailto:([^;]+)/i);
        if (ruaMatch) reporting.push(`Aggregate reports: ${ruaMatch[1]}`);
        
        const rufMatch = dmarcData.match(/ruf=mailto:([^;]+)/i);
        if (rufMatch) reporting.push(`Forensic reports: ${rufMatch[1]}`);
        
        const pctMatch = dmarcData.match(/pct=([^;]+)/i);
        if (pctMatch) reporting.push(`${pctMatch[1]}% of emails`);
        
        return reporting.length > 0 ? reporting.join(', ') : 'No reporting configured';
    }

    // Detect third-party DMARC reporting services
    detectDMARCReportingServices(dmarcData, detectedServices, domainBeingAnalyzed, record) {
        console.log(`🔍 Processing DMARC record for domain: ${domainBeingAnalyzed}`);
        console.log(`📧 DMARC data: ${dmarcData}`);
        
        // Extract RUA (aggregate reports) and RUF (forensic reports) emails
        // DMARC records can have multiple mailto: addresses separated by commas
        // e.g., rua=mailto:a@example.com,mailto:b@vali.email; ruf=mailto:c@test.com
        const reportingEmails = [];
        
        // Extract RUA value (everything between rua= and the next tag or end)
        const ruaValueMatch = dmarcData.match(/rua=([^;]+)/i);
        if (ruaValueMatch) {
            // Extract all mailto: addresses from the rua value
            const mailtoMatches = ruaValueMatch[1].match(/mailto:([^,\s]+)/gi);
            if (mailtoMatches) {
                mailtoMatches.forEach(match => {
                    const email = match.replace(/mailto:/i, '');
                    reportingEmails.push({ email, type: 'aggregate' });
                });
            }
        }
        
        // Extract RUF value (everything between ruf= and the next tag or end)
        const rufValueMatch = dmarcData.match(/ruf=([^;]+)/i);
        if (rufValueMatch) {
            // Extract all mailto: addresses from the ruf value
            const mailtoMatches = rufValueMatch[1].match(/mailto:([^,\s]+)/gi);
            if (mailtoMatches) {
                mailtoMatches.forEach(match => {
                    const email = match.replace(/mailto:/i, '');
                    reportingEmails.push({ email, type: 'forensic' });
                });
            }
        }
        
        console.log(`📬 Extracted ${reportingEmails.length} reporting emails:`, reportingEmails);
        
        // Check each reporting email to see if it's external
        reportingEmails.forEach(({ email, type }) => {
            const emailDomain = email.split('@')[1];
            console.log(`🔍 Checking email: ${email}, domain: ${emailDomain}, analyzing: ${domainBeingAnalyzed}`);
            
            if (emailDomain && emailDomain !== domainBeingAnalyzed) {
                // ANY external domain is a third-party dependency - flag it prominently
                const knownServiceName = this.identifyKnownDMARCService(emailDomain);
                const isKnownService = knownServiceName !== null;
                
                // Create clear service name that emphasizes third-party nature
                const serviceName = isKnownService 
                    ? `${knownServiceName} (3rd Party DMARC)` 
                    : `Third-Party DMARC Service (${emailDomain})`;
                
                const serviceDescription = isKnownService
                    ? `Known DMARC ${type} reporting service - External dependency`
                    : `Unknown DMARC ${type} reporting service - EXTERNAL DEPENDENCY ALERT`;
                
                console.log(`🚨 Found third-party DMARC dependency: ${serviceName} (${email})`);
                
                this.addOrUpdateService(
                    detectedServices, 
                    serviceName, 
                    {
                        description: serviceDescription,
                        reportingEmail: email,
                        reportingType: type,
                        domain: emailDomain,
                        isThirdParty: true,
                        isKnownService: isKnownService,
                        securityImplication: 'Email authentication reports sent to external service'
                    }, 
                    'security', 
                    record, 
                    'DMARC'
                );
            } else {
                console.log(`ℹ️ Internal email found: ${email} (same domain as ${domainBeingAnalyzed})`);
            }
        });
    }

    // Identify known DMARC reporting services by domain (returns null if unknown)
    identifyKnownDMARCService(domain) {
        const dmarcServices = {
            'dmarcian.com': 'Dmarcian',
            'valimail.com': 'Valimail',
            'vali.email': 'Valimail',           // Valimail's DMARC reporting domain
            'ondmarc.redsift.com': 'OnDMARC',
            'redsift.com': 'OnDMARC (Red Sift)',
            'dmarc.postmarkapp.com': 'Postmark DMARC',
            'reports.dmarc.cyber.gov.au': 'Australian Cyber Security Centre',
            'dmarc-reports.cloudflare.com': 'Cloudflare DMARC',
            'dmarc.microsoft.com': 'Microsoft DMARC',
            'google.com': 'Google DMARC',
            'reports.uri.us': 'URI DMARC',
            'agari.com': 'Agari',
            'fraudmarc.com': 'FraudMARC',
            'returnpath.com': 'Return Path',
            'proofpoint.com': 'Proofpoint',
            'easydmarc.com': 'EasyDMARC',
            'dmarcanalyzer.com': 'DMARC Analyzer',
            'mxtoolbox.com': 'MXToolbox',
            'uriports.com': 'URIports'
        };
        
        // Check for exact domain match
        if (dmarcServices[domain]) {
            return dmarcServices[domain];
        }
        
        // Check for subdomain matches
        for (const [serviceDomain, serviceName] of Object.entries(dmarcServices)) {
            if (domain.endsWith(serviceDomain)) {
                return serviceName;
            }
        }
        
        // Return null for unknown services (don't create generic names)
        return null;
    }

    // Process CAA records to detect certificate authority trust relationships
    processCAARecords(caaRecords, detectedServices, domainBeingAnalyzed) {
        // Issue #16: guard against DNSSEC meta records (RRSIG, type 46) or
        // other non-CAA entries that resolvers bundle into the CAA answer -
        // they must not create services (and malformed data must not crash).
        const actualCaaRecords = (caaRecords || []).filter(record => !record || !record.type || record.type === 257);
        console.log(`🔍 Processing ${actualCaaRecords.length} CAA records for domain: ${domainBeingAnalyzed}`);

        for (const record of actualCaaRecords) {
            const caaData = record.data;
            console.log(`🔒 Checking CAA record: ${caaData}`);

            // Parse CAA record: flags tag value
            const caaInfo = this.parseCAARecord(caaData);
            if (caaInfo && (caaInfo.tag === 'issue' || caaInfo.tag === 'issuewild')) {
                // This CAA record indicates a trusted certificate authority
                const caName = this.identifyKnownCA(caaInfo.value);
                const isKnownCA = caName !== null;
                
                // Create clear service name that emphasizes trust relationship
                const serviceName = isKnownCA 
                    ? `${caName} (Trusted Certificate Authority)` 
                    : `Certificate Authority (${caaInfo.value})`;
                
                const serviceDescription = isKnownCA
                    ? `Authorized certificate authority - Domain trusts ${caName} to issue ${caaInfo.tag === 'issuewild' ? 'wildcard ' : ''}certificates`
                    : `Authorized certificate authority - Domain trusts ${caaInfo.value} to issue ${caaInfo.tag === 'issuewild' ? 'wildcard ' : ''}certificates`;
                
                console.log(`🚨 Found certificate authority trust relationship: ${serviceName}`);
                
                this.addOrUpdateService(
                    detectedServices, 
                    serviceName, 
                    {
                        description: serviceDescription,
                        certificateAuthority: caaInfo.value,
                        flags: caaInfo.flags,
                        tag: caaInfo.tag,
                        isKnownCA: isKnownCA,
                        isTrustRelationship: true,
                        securityImplication: `Domain explicitly trusts this CA to issue ${caaInfo.tag === 'issuewild' ? 'wildcard ' : ''}SSL certificates`
                    }, 
                    'security', 
                    record, 
                    'CAA'
                );
            } else if (caaInfo && caaInfo.tag === 'iodef') {
                // CAA violation reporting endpoint
                const serviceName = `CAA Violation Reporting (${caaInfo.value})`;
                const serviceDescription = `Certificate authority violation reporting - Security incidents reported to ${caaInfo.value}`;
                
                console.log(`📧 Found CAA violation reporting: ${serviceName}`);
                
                this.addOrUpdateService(
                    detectedServices, 
                    serviceName, 
                    {
                        description: serviceDescription,
                        reportingEndpoint: caaInfo.value,
                        flags: caaInfo.flags,
                        tag: caaInfo.tag,
                        isReportingService: true,
                        securityImplication: 'Certificate authority violations will be reported to this endpoint'
                    }, 
                    'security', 
                    record, 
                    'CAA'
                );
            }
        }
    }

    // Parse CAA record data
    parseCAARecord(data) {
        // CAA record format: flags tag "value"
        const parts = data.trim().split(/\s+/);
        if (parts.length < 3) return null;
        
        const flags = parseInt(parts[0]) || 0;
        const tag = parts[1].toLowerCase();
        // Join remaining parts and remove quotes
        const value = parts.slice(2).join(' ').replace(/^["']|["']$/g, '');
        
        return {
            flags: flags,
            tag: tag,
            value: value
        };
    }

    // Identify known certificate authorities by domain
    identifyKnownCA(domain) {
        const knownCAs = {
            'letsencrypt.org': 'Let\'s Encrypt',
            'digicert.com': 'DigiCert',
            'sectigo.com': 'Sectigo',
            'comodo.com': 'Comodo',
            'godaddy.com': 'GoDaddy',
            'globalsign.com': 'GlobalSign',
            'entrust.com': 'Entrust',
            'thawte.com': 'Thawte',
            'verisign.com': 'VeriSign',
            'geotrust.com': 'GeoTrust',
            'rapidssl.com': 'RapidSSL',
            'ssl.com': 'SSL.com',
            'trustwave.com': 'Trustwave',
            'buypass.com': 'Buypass',
            'startssl.com': 'StartSSL',
            'wosign.com': 'WoSign',
            'certum.eu': 'Certum',
            'actalis.it': 'Actalis',
            'izenpe.com': 'Izenpe',
            'quovadis.com': 'QuoVadis',
            'amazon.com': 'Amazon Trust Services',
            'cloudflare.com': 'Cloudflare',
            'google.com': 'Google Trust Services',
            'microsoft.com': 'Microsoft',
            'apple.com': 'Apple'
        };
        
        // Check for exact domain match
        if (knownCAs[domain]) {
            return knownCAs[domain];
        }
        
        // Check for subdomain matches
        for (const [caDomain, caName] of Object.entries(knownCAs)) {
            if (domain.endsWith(caDomain)) {
                return caName;
            }
        }
        
        // Return null for unknown CAs (don't create generic names)
        return null;
    }

    // Extract service name from verification TXT records
    extractServiceFromVerification(data) {
        const lowerData = data.toLowerCase();
        
        // Common verification patterns
        const patterns = [
            { pattern: /google-site-verification/i, service: 'Google' },
            { pattern: /facebook-domain-verification/i, service: 'Facebook' },
            { pattern: /twitter-domain-verification/i, service: 'Twitter' },
            { pattern: /linkedin-domain-verification/i, service: 'LinkedIn' },
            { pattern: /pinterest-site-verification/i, service: 'Pinterest' },
            { pattern: /instagram-domain-verification/i, service: 'Instagram' },
            { pattern: /tiktok-domain-verification/i, service: 'TikTok' },
            { pattern: /youtube-domain-verification/i, service: 'YouTube' },
            { pattern: /_atproto/i, service: 'Bluesky' },
            { pattern: /mastodon-verification/i, service: 'Mastodon' },
            { pattern: /adobe-domain-verification/i, service: 'Adobe' },
            { pattern: /stripe-verification/i, service: 'Stripe' },
            { pattern: /paypal-domain-verification/i, service: 'PayPal' },
            { pattern: /shopify-domain-verification/i, service: 'Shopify' },
            { pattern: /hubspot.*verification/i, service: 'HubSpot' },
            { pattern: /salesforce.*verification/i, service: 'Salesforce' },
            { pattern: /mailchimp-domain-verification/i, service: 'Mailchimp' },
            { pattern: /slack-domain-verification/i, service: 'Slack' },
            { pattern: /zoom-domain-verification/i, service: 'Zoom' },
            { pattern: /atlassian-domain-verification/i, service: 'Atlassian' },
            { pattern: /pingdom-verification/i, service: 'Pingdom' },
            { pattern: /datadog-domain-verification/i, service: 'DataDog' },
            { pattern: /newrelic-domain-verification/i, service: 'New Relic' },
            { pattern: /ms.*verification|office.*verification/i, service: 'Microsoft' },
            { pattern: /cloudflare-verify/i, service: 'Cloudflare' },
            { pattern: /keybase.*verification/i, service: 'Keybase' },
            { pattern: /wordpress-verification/i, service: 'WordPress' },
            { pattern: /_ens|ens-domain-verification/i, service: 'ENS' },
            { pattern: /unstoppable-domain-verification/i, service: 'Unstoppable Domains' },
            { pattern: /_ipfs|ipfs-hash/i, service: 'IPFS' },
            { pattern: /_arweave|arweave-verification/i, service: 'Arweave' },
            { pattern: /xmpp-verification|jabber-verification/i, service: 'XMPP' },
            { pattern: /conversations-verification/i, service: 'Conversations.im' },
            { pattern: /matrix-verification/i, service: 'Matrix' },
            { pattern: /discord-domain-verification/i, service: 'Discord' },
            { pattern: /telegram-domain-verification/i, service: 'Telegram' }
        ];
        
        for (const { pattern, service } of patterns) {
            if (pattern.test(data)) {
                return service;
            }
        }
        
        // Try to extract service name from common patterns like "servicename-verification="
        const match = lowerData.match(/^([a-z0-9]+)[-_](?:site[-_]|domain[-_])?verif/);
        if (match && match[1] && match[1].length > 2) {
            return match[1].charAt(0).toUpperCase() + match[1].slice(1);
        }
        
        return null;
    }

    // Process SRV records to detect service dependencies
    processSRVRecords(srvRecords, detectedServices, domainBeingAnalyzed) {
        console.log(`🔍 Processing ${srvRecords.length} SRV records for domain: ${domainBeingAnalyzed}`);
        
        for (const record of srvRecords) {
            const srvInfo = record.parsedInfo;
            if (!srvInfo) continue;
            
            console.log(`🔧 Processing SRV service: ${srvInfo.service} → ${srvInfo.target}`);
            
            // Create service name based on the discovered service
            const serviceName = `${srvInfo.serviceType.name} Service (${srvInfo.service})`;
            const serviceDescription = `${srvInfo.description} - Target: ${srvInfo.target}:${srvInfo.port}`;
            
            console.log(`🚨 Found SRV service dependency: ${serviceName}`);
            
            this.addOrUpdateService(
                detectedServices, 
                serviceName, 
                {
                    description: serviceDescription,
                    target: srvInfo.target,
                    port: srvInfo.port,
                    priority: srvInfo.priority,
                    weight: srvInfo.weight,
                    servicePattern: srvInfo.service,
                    serviceCategory: srvInfo.serviceType.category,
                    isServiceDiscovery: true,
                    securityImplication: `Service accessible via SRV record discovery on ${srvInfo.target}:${srvInfo.port}`
                }, 
                'other', // As requested, classify SRV services under "Other services"
                record, 
                'SRV'
            );
        }
    }

    // Detect XMPP services from subdomain patterns
    detectXMPPServices(subdomainResults, detectedServices = null) {
        console.log(`🔍 Analyzing ${subdomainResults.length} subdomains for XMPP service patterns...`);
        
        // If no detectedServices map provided, create a temporary one and return results as array
        const isReturnArray = !detectedServices;
        if (!detectedServices) {
            detectedServices = new Map();
        }
        
        const xmppPatterns = [
            // Common XMPP subdomain patterns
            { pattern: /^(xmpp|jabber|chat|im|talk|conference|muc|pubsub)\./, service: 'XMPP Service' },
            { pattern: /\.(xmpp|jabber)\./, service: 'XMPP Service' },
            // Specific XMPP service patterns
            { pattern: /^(bosh|websocket)\./, service: 'XMPP Web/BOSH Gateway' },
            { pattern: /^(upload|proxy|voice|video)\./, service: 'XMPP Media Services' },
            // Known XMPP service providers
            { pattern: /^(conversations|prosody|ejabberd|openfire|tigase)\./, service: 'XMPP Server' },
            // XMPP-specific subdomains
            { pattern: /^(register|invite|admin|mod|moderator)\..*\.(im|chat|xmpp)$/, service: 'XMPP Management' },
            // Federation and transport subdomains
            { pattern: /^(s2s|transport|gateway|bridge)\./, service: 'XMPP Federation/Transport' },
        ];
        
        for (const subdomainResult of subdomainResults) {
            const subdomain = subdomainResult.subdomain;
            
            for (const { pattern, service } of xmppPatterns) {
                if (pattern.test(subdomain)) {
                    console.log(`🎯 Detected XMPP pattern in subdomain: ${subdomain} -> ${service}`);
                    
                    // Check if subdomain has actual IP resolution
                    const hasResolution = subdomainResult.ip || 
                                        (subdomainResult.ipAddresses && subdomainResult.ipAddresses.length > 0) ||
                                        (subdomainResult.records && subdomainResult.records.A && subdomainResult.records.A.length > 0);
                    
                    if (hasResolution) {
                        this.addOrUpdateService(
                            detectedServices,
                            `${service} (${subdomain})`,
                            {
                                description: `${service} detected via subdomain pattern analysis`,
                                subdomain: subdomain,
                                ip: subdomainResult.ip || subdomainResult.ipAddresses?.[0] || 'Resolved',
                                detectionMethod: 'subdomain-pattern',
                                isXMPPService: true,
                                securityImplication: 'Communication service - may handle sensitive messaging data'
                            },
                            'communication',
                            {
                                name: subdomain,
                                data: subdomainResult.ip || 'Pattern Detection',
                                subdomain: subdomain
                            },
                            'Subdomain-Pattern'
                        );
                    }
                }
            }
        }
        
        console.log(`✅ XMPP subdomain analysis complete`);
        
        // If called without detectedServices parameter, return array of detected services
        if (isReturnArray) {
            return Array.from(detectedServices.values());
        }
    }

    // Enhanced ASN-based vendor classification
    classifyVendor(asnInfo) {
        if (!asnInfo || !asnInfo.asn) {
            return { vendor: 'Unknown', category: 'infrastructure' };
        }
        
        const asn = asnInfo.asn.toLowerCase();
        
        // Check for known cloud providers
        if (asn.includes('amazon') || asn.includes('aws')) {
            return { 
                vendor: 'Amazon AWS', 
                category: 'cloud',
                asn: asnInfo.asn,
                location: asnInfo.location,
                city: asnInfo.city,
                isp: asnInfo.isp
            };
        } else if (asn.includes('digitalocean')) {
            return { 
                vendor: 'DigitalOcean', 
                category: 'cloud',
                asn: asnInfo.asn,
                location: asnInfo.location,
                city: asnInfo.city,
                isp: asnInfo.isp
            };
        } else if (asn.includes('linode')) {
            return { 
                vendor: 'Linode', 
                category: 'cloud',
                asn: asnInfo.asn,
                location: asnInfo.location,
                city: asnInfo.city,
                isp: asnInfo.isp
            };
        } else if (asn.includes('hetzner')) {
            return { 
                vendor: 'Hetzner', 
                category: 'cloud',
                asn: asnInfo.asn,
                location: asnInfo.location,
                city: asnInfo.city,
                isp: asnInfo.isp
            };
        } else {
            return { 
                vendor: asnInfo.asn || 'Unknown',
                category: 'infrastructure',
                asn: asnInfo.asn,
                location: asnInfo.location,
                city: asnInfo.city,
                isp: asnInfo.isp
            };
        }
    }

    // Security analysis methods
    detectDNSSecurityIssues(records) {
        const issues = [];
        
        if (!records.SPF || records.SPF.length === 0) {
            issues.push({
                type: 'missing_spf',
                risk: 'high',
                description: 'Missing SPF record - vulnerable to email spoofing',
                recommendation: 'Add SPF record to prevent email spoofing'
            });
        }
        
        if (!records.DMARC || records.DMARC.length === 0) {
            issues.push({
                type: 'missing_dmarc',
                risk: 'medium',
                description: 'Missing DMARC record - no email authentication policy',
                recommendation: 'Add DMARC record to protect against email spoofing'
            });
        }
        
        if (records.SPF) {
            for (const spfRecord of records.SPF) {
                const spfData = spfRecord.data.toLowerCase();
                if (spfData.includes('+all') || spfData.includes('?all')) {
                    issues.push({
                        type: 'weak_spf',
                        risk: 'medium',
                        description: 'Weak SPF record - too permissive',
                        recommendation: 'Use more restrictive SPF record (e.g., ~all instead of +all)',
                        record: spfData
                    });
                }
            }
        }
        
        // Check for excessive CAA entries (more than 3 means weak certificate authority controls)
        // Issue #16: count only actual CAA records - defensive guard against DNSSEC meta
        // records (RRSIG) or other non-CAA entries polluting the array.
        const caaRecordCount = (records.CAA || [])
            .filter(record => !record || !record.type || record.type === 257)
            .length;
        if (caaRecordCount > 3) {
            issues.push({
                type: 'excessive_caa_entries',
                risk: 'medium',
                description: `Excessive CAA entries (${caaRecordCount}) - weak certificate authority controls`,
                recommendation: 'Reduce CAA entries to 3 or fewer. Having too many authorized CAs weakens security controls and increases attack surface. Limit to only essential certificate authorities.',
                recordCount: caaRecordCount,
                details: 'CAA (Certificate Authority Authorization) records specify which Certificate Authorities are allowed to issue certificates. Too many authorized CAs means the security gate is wide open, allowing multiple bypasses.'
            });
        }
        
        return issues;
    }

    // Detect wildcard certificate security implications.
    // Reports certificate patterns and currently-valid certificates instead of raw
    // CT-log entries: crt.sh/SSLMate return one entry per CT-log inclusion, so raw
    // counts inflate findings with cross-log duplicates and years of expired
    // certificates (e.g. 293 observations -> 191 unique certs -> 4 valid now).
    detectWildcardCertificateIssues(wildcardCertificates, baseDomain = null) {
        const issues = [];

        if (!wildcardCertificates || wildcardCertificates.length === 0) {
            return issues;
        }

        console.log(`🔍 Analyzing ${wildcardCertificates.length} wildcard certificate observations for security implications...`);

        const now = new Date();
        const oneYearInMs = 365 * 24 * 60 * 60 * 1000; // 1 year in milliseconds

        const analysis = this.analyzeWildcardCertPatterns(wildcardCertificates, now);

        // Split patterns by scope: top-level = the wildcard base equals the scanned domain
        const topLevelPatterns = analysis.patterns.filter(p => this.isTopLevelWildcardPattern(p.domain, baseDomain));
        const subdomainPatterns = analysis.patterns.filter(p => !this.isTopLevelWildcardPattern(p.domain, baseDomain));

        // Check for long-term certificates (1+ year validity, currently active)
        const longTermCerts = analysis.certificates.filter(cert => {
            if (!cert.notBefore || !cert.notAfter) {
                return false;
            }

            try {
                const notBefore = new Date(cert.notBefore);
                const notAfter = new Date(cert.notAfter);
                const validityPeriod = notAfter.getTime() - notBefore.getTime();
                const isCurrentlyActive = now >= notBefore && now <= notAfter;
                const isLongTerm = validityPeriod >= oneYearInMs;

                return isCurrentlyActive && isLongTerm;
            } catch (error) {
                console.warn(`Failed to parse certificate dates for ${cert.domain}:`, error);
                return false;
            }
        });

        // Data accuracy warning - only meaningful while a wildcard pattern is actively in use.
        // Gated on per-certificate status (a cert with notAfter >= now is provably valid even
        // when its notBefore is missing and the period-based continuity check cannot run).
        const activePatterns = analysis.patterns.filter(p => p.activeCount > 0);
        if (activePatterns.length > 0) {
            const activeCertCount = activePatterns.reduce((sum, p) => sum + p.activeCount, 0);
            issues.push({
                type: 'wildcard_certificate_data_accuracy',
                risk: 'medium',
                description: this.buildDataAccuracyDescription(activePatterns),
                recommendation: 'Wildcard certificates allow SSL for any subdomain matching the pattern. Subdomains using these certificates may not appear in Certificate Transparency logs, making discovery incomplete. Consider manual subdomain enumeration techniques.',
                details: {
                    certificateCount: activeCertCount,
                    activeCertificateCount: activeCertCount,
                    expiredCertificateCount: analysis.expiredCount,
                    unknownCertificateCount: analysis.unknownCount,
                    rawObservationCount: analysis.rawObservationCount,
                    patterns: activePatterns.map(p => p.domain),
                    patternDetails: activePatterns.map(p => this.wildcardPatternSummary(p))
                },
                securityImplication: 'Subdomain discovery may be inaccurate - domains with wildcard certificates can have many more subdomains than what appears in CT logs'
            });
        }

        // Long-term certificate security concern
        if (longTermCerts.length > 0) {
            issues.push({
                type: 'wildcard_certificate_long_term',
                risk: 'high',
                description: `Long-term wildcard certificates detected (${longTermCerts.length}) - 1+ year validity, currently active`,
                recommendation: 'Long-term certificates pose a significant security risk if compromised. Consider using shorter validity periods (90 days or less) and automated certificate rotation. If a long-term wildcard certificate is stolen, attackers gain extended decryption access to all matching subdomains.',
                details: {
                    certificateCount: longTermCerts.length,
                    certificates: longTermCerts.map(cert => {
                        const notBefore = new Date(cert.notBefore);
                        const notAfter = new Date(cert.notAfter);
                        const validityDays = Math.round((notAfter.getTime() - notBefore.getTime()) / (24 * 60 * 60 * 1000));
                        const daysRemaining = Math.round((notAfter.getTime() - now.getTime()) / (24 * 60 * 60 * 1000));

                        return {
                            domain: cert.domain,
                            issuer: cert.issuer,
                            source: cert.source,
                            validFrom: cert.notBefore,
                            validTo: cert.notAfter,
                            validityDays: validityDays,
                            daysRemaining: daysRemaining,
                            certificateId: cert.certificateId
                        };
                    })
                },
                securityImplication: 'Long-term wildcard certificates provide attackers with extended decryption access if compromised. A stolen certificate can be used to decrypt traffic for all matching subdomains for the remaining validity period.'
            });
        }

        // Active wildcard certificates grouped by scope (top-level = high risk, subdomain = medium)
        const topLevelActive = topLevelPatterns.filter(p => p.activeCount > 0);
        if (topLevelActive.length > 0) {
            issues.push(this.buildActiveWildcardFinding(topLevelActive, analysis, 'Top-level', 'high',
                'allow SSL for any subdomain',
                'Consider using specific certificates for individual subdomains to limit attack surface',
                'Top-level wildcard certificates can be misused if subdomain takeover occurs or if certificate is compromised'));
        }

        // Historical-only usage (nothing currently valid) downgraded to low risk
        const topLevelHistorical = topLevelPatterns.filter(p => p.activeCount === 0);
        if (topLevelHistorical.length > 0) {
            issues.push(this.buildHistoricalWildcardFinding(topLevelHistorical, analysis, 'Top-level'));
        }

        const subdomainActive = subdomainPatterns.filter(p => p.activeCount > 0);
        if (subdomainActive.length > 0) {
            issues.push(this.buildActiveWildcardFinding(subdomainActive, analysis, 'Subdomain', 'medium',
                'allow SSL for any subdomain matching the pattern',
                'Ensure proper subdomain access controls are in place',
                'Wildcard certificates can be misused if subdomain takeover occurs or if certificate is compromised'));
        }

        const subdomainHistorical = subdomainPatterns.filter(p => p.activeCount === 0);
        if (subdomainHistorical.length > 0) {
            issues.push(this.buildHistoricalWildcardFinding(subdomainHistorical, analysis, 'Subdomain'));
        }

        console.log(`✅ Created ${issues.length} wildcard certificate findings from ${analysis.rawObservationCount} CT observations (${analysis.certificates.length} unique certificates, ${activePatterns.length} pattern(s) currently active)`);
        return issues;
    }

    // Normalize raw wildcard observations into per-pattern analysis:
    // dedupe (the same certificate appears once per CT-log inclusion), classify by
    // expiry, and merge validity windows into continuous usage periods.
    analyzeWildcardCertPatterns(wildcardCertificates, now) {
        const unique = new Map();
        for (const cert of wildcardCertificates) {
            // Instant-normalized key (see wildcardDateKey): crt.sh (naive ISO) and SSLMate
            // (Z-suffixed ISO) render the same instant differently; both must dedupe to one.
            const key = `${cert.domain}|${cert.issuer}|${this.wildcardDateKey(cert.notBefore)}|${this.wildcardDateKey(cert.notAfter)}`;
            if (!unique.has(key)) {
                unique.set(key, cert);
            }
        }
        const certificates = Array.from(unique.values());

        const byPattern = new Map();
        for (const cert of certificates) {
            if (!byPattern.has(cert.domain)) {
                byPattern.set(cert.domain, []);
            }
            byPattern.get(cert.domain).push(cert);
        }

        const patterns = [];
        for (const [domain, certs] of byPattern) {
            let activeCount = 0;
            let expiredCount = 0;
            for (const cert of certs) {
                const status = this.getWildcardCertStatus(cert, now);
                if (status === 'active') {
                    activeCount++;
                } else if (status === 'expired') {
                    expiredCount++;
                }
            }
            patterns.push({
                domain,
                certs,
                activeCount,
                expiredCount,
                unknownCount: certs.length - activeCount - expiredCount,
                continuity: this.analyzeWildcardContinuity(certs, now),
                certDetails: this.sortWildcardCertDetails(certs.map(c => this.wildcardCertDetail(c, now)))
            });
        }

        let expiredCount = 0;
        let unknownCount = 0;
        for (const cert of certificates) {
            const status = this.getWildcardCertStatus(cert, now);
            if (status === 'expired') {
                expiredCount++;
            } else if (status === 'unknown') {
                unknownCount++;
            }
        }

        return {
            patterns,
            certificates,
            rawObservationCount: wildcardCertificates.length,
            expiredCount,
            unknownCount
        };
    }

    // Instant-normalized key so equivalent validity dates formatted differently
    // by different sources dedupe to the same certificate: crt.sh emits naive ISO
    // (no timezone), SSLMate emits Z-suffixed ISO - both mean the same instant.
    wildcardDateKey(value) {
        if (!value) {
            return '';
        }
        const str = String(value);
        const normalized = /[zZ]$|[+-]\d{2}:?\d{2}$/.test(str) ? str : `${str}Z`;
        const ms = Date.parse(normalized);
        return isNaN(ms) ? str : String(ms);
    }

    // 'active' only when a parseable validity window covers now; missing/unparseable
    // or not-yet-valid dates can never prove an active wildcard.
    // Note: raw strings are parsed as-is (new Date treats naive ISO as local time),
    // matching the pre-existing classification behavior; only the dedup key
    // (wildcardDateKey) normalizes to UTC so cross-source instants compare equal.
    getWildcardCertStatus(cert, now) {
        const nowMs = now.getTime();
        if (cert.notBefore) {
            const from = new Date(cert.notBefore);
            if (!isNaN(from.getTime()) && from.getTime() > nowMs) {
                return 'unknown';
            }
        }
        if (!cert.notAfter) {
            return 'unknown';
        }
        const expiry = new Date(cert.notAfter);
        if (isNaN(expiry.getTime())) {
            return 'unknown';
        }
        return expiry.getTime() >= nowMs ? 'active' : 'expired';
    }

    // Merge certificate validity windows into usage periods. Overlapping or
    // adjacent (<= 1 day) windows merge; anything else is a real usage gap.
    // Note: CT logs are incomplete before ~2018, so pre-2018 gaps may be artifacts.
    analyzeWildcardContinuity(certs, now) {
        const windows = [];
        for (const cert of certs) {
            if (!cert.notBefore || !cert.notAfter) {
                continue;
            }
            const from = new Date(cert.notBefore);
            const to = new Date(cert.notAfter);
            if (isNaN(from.getTime()) || isNaN(to.getTime())) {
                continue;
            }
            if (from.getTime() > now.getTime()) {
                continue; // future-dated windows are not usage history and must not create past gaps
            }
            windows.push({ from, to });
        }

        if (windows.length === 0) {
            return { hasDates: false, activeNow: false, continuous: null, since: null, currentStreakSince: null, lastExpiry: null, periods: [], gaps: [] };
        }

        windows.sort((a, b) => a.from - b.from);
        const GRACE_MS = 24 * 60 * 60 * 1000; // adjacent windows (<= 1 day apart) count as continuous
        const periods = [];
        for (const w of windows) {
            const last = periods[periods.length - 1];
            if (last && w.from.getTime() <= last.to.getTime() + GRACE_MS) {
                if (w.to.getTime() > last.to.getTime()) {
                    last.to = w.to;
                }
            } else {
                periods.push({ from: w.from, to: w.to });
            }
        }

        const gaps = [];
        for (let i = 0; i < periods.length - 1; i++) {
            gaps.push({
                from: periods[i].to.toISOString(),
                to: periods[i + 1].from.toISOString(),
                days: Math.round((periods[i + 1].from.getTime() - periods[i].to.getTime()) / (24 * 60 * 60 * 1000))
            });
        }

        const nowMs = now.getTime();
        const currentPeriod = periods.find(p => p.to.getTime() >= nowMs) || null;

        return {
            hasDates: true,
            activeNow: currentPeriod !== null,
            continuous: periods.length === 1,
            since: periods[0].from.toISOString(),
            currentStreakSince: currentPeriod ? currentPeriod.from.toISOString() : null,
            lastExpiry: periods[periods.length - 1].to.toISOString(),
            periods: periods.map(p => ({ from: p.from.toISOString(), to: p.to.toISOString() })),
            gaps
        };
    }

    // Top-level wildcard = the wildcard base equals the scanned domain.
    // Robust for multi-label TLDs (e.g. *.foo.co.uk) unlike a label-count regex.
    // Falls back to the legacy label-count heuristic when no base domain is available.
    isTopLevelWildcardPattern(patternDomain, baseDomain) {
        const target = String(patternDomain || '').toLowerCase();
        if (!target.startsWith('*.')) {
            return false;
        }
        if (baseDomain) {
            const base = String(baseDomain).toLowerCase().replace(/\.+$/, '');
            return target.slice(2) === base;
        }
        return /^\*\.[^.]+\.[^.]+$/.test(target);
    }

    formatWildcardMonthYear(isoDate) {
        const d = new Date(isoDate);
        if (isNaN(d.getTime())) {
            return 'unknown';
        }
        return d.toLocaleDateString('en-US', { month: 'short', year: 'numeric' });
    }

    // 'continuous use since Sep 2014' / 'current streak since Jun 2023 after 1 gap' / ''
    formatWildcardContinuityFragment(continuity) {
        if (!continuity || !continuity.hasDates || !continuity.activeNow) {
            return '';
        }
        if (continuity.continuous) {
            return `continuous use since ${this.formatWildcardMonthYear(continuity.since)}`;
        }
        const gapCount = continuity.gaps.length;
        const gapPart = gapCount > 0 ? ` after ${gapCount} gap${gapCount > 1 ? 's' : ''}` : '';
        return `current streak since ${this.formatWildcardMonthYear(continuity.currentStreakSince)}${gapPart}`;
    }

    // '*.a.com, *.b.com' / '*.a.com, *.b.com +2 more'
    formatWildcardPatternList(domains, maxList = 3) {
        if (domains.length <= maxList) {
            return domains.join(', ');
        }
        return `${domains.slice(0, maxList).join(', ')} +${domains.length - maxList} more`;
    }

    wildcardPatternSummary(pattern) {
        return {
            domain: pattern.domain,
            activeCertificateCount: pattern.activeCount,
            expiredCertificateCount: pattern.expiredCount,
            continuity: pattern.continuity
        };
    }

    wildcardCertDetail(cert, now) {
        const status = this.getWildcardCertStatus(cert, now);
        const detail = {
            domain: cert.domain,
            issuer: cert.issuer,
            source: cert.source,
            validFrom: cert.notBefore,
            validTo: cert.notAfter,
            certificateId: cert.certificateId,
            status
        };
        if (status === 'active' && cert.notAfter) {
            const expiry = new Date(cert.notAfter);
            detail.daysRemaining = Math.ceil((expiry.getTime() - now.getTime()) / (24 * 60 * 60 * 1000));
        }
        return detail;
    }

    // Active certificates first (soonest expiry first), then expired (most recently
    // expired first), unknown dates last - so UI examples and exports lead with live certs.
    sortWildcardCertDetails(details) {
        const rank = { active: 0, expired: 1, unknown: 2 };
        return details.sort((a, b) => {
            if (rank[a.status] !== rank[b.status]) {
                return rank[a.status] - rank[b.status];
            }
            if (a.status === 'active') {
                return new Date(a.validTo) - new Date(b.validTo);
            }
            return new Date(b.validTo || 0) - new Date(a.validTo || 0);
        });
    }

    buildDataAccuracyDescription(activePatterns) {
        const domains = activePatterns.map(p => p.domain);
        if (domains.length === 1) {
            const continuityFragment = this.formatWildcardContinuityFragment(activePatterns[0].continuity);
            const continuityPart = continuityFragment ? ` (${continuityFragment})` : '';
            return `Wildcard certificate in use: ${domains[0]}${continuityPart} - subdomains matching this pattern may not appear in Certificate Transparency logs`;
        }
        return `Wildcard certificates in use (${domains.length} patterns): ${this.formatWildcardPatternList(domains)} - subdomains matching these patterns may not appear in Certificate Transparency logs`;
    }

    buildActiveWildcardFinding(patterns, analysis, scopeLabel, risk, capability, recommendation, implication) {
        const certDetails = this.sortWildcardCertDetails(patterns.flatMap(p => p.certDetails));
        const activeCertCount = patterns.reduce((sum, p) => sum + p.activeCount, 0);
        const expiredCertCount = patterns.reduce((sum, p) => sum + p.expiredCount, 0);
        const unknownCertCount = patterns.reduce((sum, p) => sum + p.unknownCount, 0);
        const domains = patterns.map(p => p.domain);

        const scope = scopeLabel.toLowerCase();
        const patternLabel = patterns.length > 1
            ? `Active ${scope} wildcard certificates (${patterns.length} patterns): ${this.formatWildcardPatternList(domains)}`
            : `Active ${scope} wildcard certificate: ${domains[0]}`;
        const continuityFragment = patterns.length === 1 ? this.formatWildcardContinuityFragment(patterns[0].continuity) : '';
        const validityPart = `(${activeCertCount} certificate${activeCertCount !== 1 ? 's' : ''} valid now${continuityFragment ? `, ${continuityFragment}` : ''})`;

        return {
            type: 'wildcard_certificate_active',
            risk,
            description: `${patternLabel} ${validityPart} - ${capability}`,
            recommendation,
            details: {
                certificateCount: activeCertCount,
                activeCertificateCount: activeCertCount,
                expiredCertificateCount: expiredCertCount,
                unknownCertificateCount: unknownCertCount,
                rawObservationCount: analysis.rawObservationCount,
                patterns: domains,
                patternDetails: patterns.map(p => this.wildcardPatternSummary(p)),
                certificates: certDetails
            },
            securityImplication: implication
        };
    }

    buildHistoricalWildcardFinding(patterns, analysis, scopeLabel) {
        const certDetails = this.sortWildcardCertDetails(patterns.flatMap(p => p.certDetails));
        const expiredCertCount = patterns.reduce((sum, p) => sum + p.expiredCount, 0);
        const unknownCertCount = patterns.reduce((sum, p) => sum + p.unknownCount, 0);
        const domains = patterns.map(p => p.domain);

        const scope = scopeLabel.toLowerCase();
        const patternLabel = patterns.length > 1
            ? `Historical ${scope} wildcard certificates observed (${patterns.length} patterns): ${this.formatWildcardPatternList(domains)}`
            : `Historical ${scope} wildcard certificates observed: ${domains[0]}`;

        // Usage-period fragment (single pattern with known dates only)
        let periodFragment = '';
        if (patterns.length === 1) {
            const continuity = patterns[0].continuity;
            if (continuity.hasDates) {
                if (continuity.periods.length === 1) {
                    periodFragment = ` (${this.formatWildcardMonthYear(continuity.periods[0].from)} - ${this.formatWildcardMonthYear(continuity.periods[0].to)})`;
                } else {
                    periodFragment = ` (last expired ${this.formatWildcardMonthYear(continuity.lastExpiry)})`;
                }
            }
        }

        return {
            type: 'wildcard_certificate_historical',
            risk: 'low',
            description: `${patternLabel}${periodFragment} - no active wildcard`,
            recommendation: 'No wildcard certificate for this pattern is currently valid. CT-based subdomain discovery is likely complete for it; no action required.',
            details: {
                certificateCount: expiredCertCount + unknownCertCount,
                activeCertificateCount: 0,
                expiredCertificateCount: expiredCertCount,
                unknownCertificateCount: unknownCertCount,
                rawObservationCount: analysis.rawObservationCount,
                patterns: domains,
                patternDetails: patterns.map(p => this.wildcardPatternSummary(p)),
                certificates: certDetails
            },
            securityImplication: 'Expired wildcard certificates cannot secure new subdomains; the historical pattern may hint at previously used infrastructure.'
        };
    }

    detectEmailSecurityIssues(records) {
        const issues = [];
        
        if (records.DMARC) {
            for (const dmarcRecord of records.DMARC) {
                const dmarcData = dmarcRecord.data.toLowerCase();
                if (dmarcData.includes('p=none')) {
                    issues.push({
                        type: 'weak_dmarc',
                        risk: 'medium',
                        description: 'Weak DMARC policy - monitor only',
                        recommendation: 'Consider stronger DMARC policy (quarantine or reject)',
                        record: dmarcData
                    });
                }
            }
        }
        
        return issues;
    }

    detectInterestingInfrastructureFindings(records, subdomains) {
        const findings = [];
        
        const servicePatterns = ['ftp', 'telnet', 'ssh', 'smtp', 'pop3', 'imap', 'rdp', 'vnc'];
        const interestingPatterns = ['admin', 'login', 'test', 'dev', 'staging', 'backup', 'db', 'database', 'api', 'internal', 'private'];
        
        // Only analyze subdomains that have active IP addresses (not historical records)
        const activeSubdomains = subdomains.filter(subdomain => 
            subdomain.ip || 
            (subdomain.ipAddresses && subdomain.ipAddresses.length > 0)
        );
        
        for (const subdomain of activeSubdomains) {
            // Use standardized ipAddresses array
            const subdomainIP = subdomain.ipAddresses && subdomain.ipAddresses.length > 0 ? 
                subdomain.ipAddresses[0] : null;
            
            // Get subdomain name safely
            const subdomainName = subdomain?.subdomain || subdomain?.name || '';
            
            // Service-related subdomain detection (only for subdomains with IPs)
            if (subdomainIP && subdomainName) {
                for (const service of servicePatterns) {
                    const serviceRegex = new RegExp(`\\b${service}\\b`, 'i');
                    if (serviceRegex.test(subdomainName)) {
                        findings.push({
                            type: 'service_subdomain',
                            risk: 'info',
                            description: `Service-related subdomain: ${service.toUpperCase()}`,
                            recommendation: `Explore this subdomain for ${service.toUpperCase()} service insights`,
                            subdomain: subdomainName,
                            service: service,
                            ip: subdomainIP
                        });
                    }
                }
            }

            for (const pattern of interestingPatterns) {
                const fullDomain = subdomainName;
                
                if (fullDomain) {
                    // Extract subdomain part by removing domain.tld (last 2 parts)
                    const parts = fullDomain.split('.');
                    
                    if (parts.length > 2) {
                        // Get everything except the last 2 parts (domain + TLD)
                        const subdomainPart = parts.slice(0, -2).join('.');
                        
                        // Check pattern only in the actual subdomain part
                        const regex = new RegExp(`(^|\\.|-)${pattern}(\\.|$|-|$)`, 'i');
                        
                        if (regex.test(subdomainPart)) {
                            findings.push({
                                type: 'interesting_subdomain',
                                risk: 'info',
                                description: `Interesting subdomain pattern: ${pattern}`,
                                recommendation: 'Explore this subdomain for potential insights (pattern-based detection only)',
                                subdomain: fullDomain,
                                pattern: pattern,
                                ip: subdomainIP || 'Active subdomain'
                            });
                        }
                    }
                }
            }

            // Infrastructure exposure detection via CNAME targets
            const cnameTarget = subdomain.cnameTarget;
            if (cnameTarget && subdomainName) {
                const exposedDetails = this._detectInfrastructureExposure(cnameTarget);
                if (exposedDetails.length > 0) {
                    const hasLowRisk = exposedDetails.some(d => d.risk === 'low');
                    findings.push({
                        type: 'infrastructure_exposure',
                        risk: hasLowRisk ? 'low' : 'info',
                        description: `Infrastructure exposed: ${exposedDetails.map(d => d.label).join(', ')}`,
                        recommendation: 'CNAME records reveal internal infrastructure naming. Consider using generic hostnames to reduce information leakage.',
                        subdomain: subdomainName,
                        cnameTarget: cnameTarget,
                        exposedDetails: exposedDetails.map(d => d.label),
                        category: 'infrastructure_exposure',
                        ip: subdomainIP || 'Active subdomain'
                    });
                }
            }
            
        }
        
        console.log(`🔍 Interesting findings analysis: ${activeSubdomains.length} active subdomains analyzed, ${findings.length} findings discovered`);
        
        return findings;
    }

    /**
     * Tokenizes a CNAME target hostname and matches against known infrastructure keywords.
     * Returns an array of { keyword, label, risk } objects for each match found.
     */
    _detectInfrastructureExposure(cnameTarget) {
        const infraKeywords = {
            // Container / Orchestration — risk: low
            'k8s':        { label: 'k8s (Kubernetes)',       risk: 'low' },
            'kubernetes': { label: 'Kubernetes',             risk: 'low' },
            'eks':        { label: 'EKS (AWS Kubernetes)',   risk: 'low' },
            'gke':        { label: 'GKE (Google Kubernetes)',risk: 'low' },
            'aks':        { label: 'AKS (Azure Kubernetes)', risk: 'low' },
            'docker':     { label: 'Docker',                 risk: 'low' },
            'container':  { label: 'Container',              risk: 'low' },
            'ecs':        { label: 'ECS (AWS Containers)',   risk: 'low' },
            'fargate':    { label: 'Fargate (AWS)',          risk: 'low' },

            // CI/CD and DevTools — risk: low
            'gitlab':     { label: 'GitLab',                 risk: 'low' },
            'jenkins':    { label: 'Jenkins',                risk: 'low' },
            'argocd':     { label: 'Argo CD',                risk: 'low' },
            'argo':       { label: 'Argo',                   risk: 'low' },
            'drone':      { label: 'Drone CI',               risk: 'low' },
            'concourse':  { label: 'Concourse CI',           risk: 'low' },
            'circleci':   { label: 'CircleCI',               risk: 'low' },
            'teamcity':   { label: 'TeamCity',               risk: 'low' },

            // Databases — risk: low
            'redis':         { label: 'Redis',               risk: 'low' },
            'postgres':      { label: 'PostgreSQL',          risk: 'low' },
            'mysql':         { label: 'MySQL',               risk: 'low' },
            'mongo':         { label: 'MongoDB',             risk: 'low' },
            'elasticsearch': { label: 'Elasticsearch',       risk: 'low' },
            'cassandra':     { label: 'Cassandra',           risk: 'low' },
            'memcached':     { label: 'Memcached',           risk: 'low' },

            // Messaging / Queue — risk: low
            'kafka':      { label: 'Kafka',                  risk: 'low' },
            'rabbitmq':   { label: 'RabbitMQ',               risk: 'low' },
            'sqs':        { label: 'SQS (AWS Queue)',        risk: 'low' },
            'nats':       { label: 'NATS',                   risk: 'low' },
            'pulsar':     { label: 'Pulsar',                 risk: 'low' },

            // Monitoring / Observability — risk: low
            'grafana':    { label: 'Grafana',                risk: 'low' },
            'prometheus': { label: 'Prometheus',             risk: 'low' },
            'posthog':    { label: 'PostHog',                risk: 'low' },
            'datadog':    { label: 'Datadog',                risk: 'low' },
            'kibana':     { label: 'Kibana',                 risk: 'low' },
            'loki':       { label: 'Loki',                   risk: 'low' },
            'jaeger':     { label: 'Jaeger',                 risk: 'low' },
            'sentry':     { label: 'Sentry',                 risk: 'low' },

            // API Gateways — risk: low
            'kong':       { label: 'Kong Gateway',           risk: 'low' },
            'istio':      { label: 'Istio',                  risk: 'low' },
            'envoy':      { label: 'Envoy Proxy',            risk: 'low' },
            'traefik':    { label: 'Traefik',                risk: 'low' },

            // Storage — risk: low
            'minio':      { label: 'MinIO',                  risk: 'low' },
            'ceph':       { label: 'Ceph',                   risk: 'low' },
            'gluster':    { label: 'GlusterFS',              risk: 'low' },

            // Internal markers — risk: low
            'internal':   { label: 'Internal resource',      risk: 'low' },
            'private':    { label: 'Private resource',       risk: 'low' },
            'corp':       { label: 'Corporate resource',     risk: 'low' },
            'intranet':   { label: 'Intranet resource',      risk: 'low' },
            'mgmt':       { label: 'Management interface',   risk: 'low' },

            // Sensitive context — risk: info
            'payment':      { label: 'Payment context',      risk: 'info' },
            'vault':        { label: 'Vault (secrets)',      risk: 'info' },
            'secret':       { label: 'Secrets context',      risk: 'info' },
        };

        const tokens = cnameTarget.toLowerCase().split(/[-.]/).filter(t => t.length > 0);
        const matched = [];
        const seen = new Set();

        for (const token of tokens) {
            if (infraKeywords[token] && !seen.has(token)) {
                seen.add(token);
                matched.push({ keyword: token, ...infraKeywords[token] });
            }
        }

        return matched;
    }

    // Helper function to check if an IP address is private/internal
    // Returns false for public IPs, or an object with details for private IPs
    isPrivateIP(ip) {
        if (!ip || typeof ip !== 'string') return false;
        
        const parts = ip.split('.').map(Number);
        if (parts.length !== 4 || parts.some(p => isNaN(p) || p < 0 || p > 255)) {
            return false; // Invalid IP format
        }
        
        const [a, b, c, d] = parts;
        
        // 10.0.0.0/8 - Private network (Class A)
        if (a === 10) {
            return {
                isPrivate: true,
                range: '10.0.0.0/8',
                type: 'RFC 1918 Private Network (Class A)',
                description: 'Large private network block commonly used in enterprise environments'
            };
        }
        
        // 172.16.0.0/12 - Private network (Class B)
        if (a === 172 && b >= 16 && b <= 31) {
            return {
                isPrivate: true,
                range: '172.16.0.0/12',
                type: 'RFC 1918 Private Network (Class B)',
                description: 'Medium-sized private network block'
            };
        }
        
        // 192.168.0.0/16 - Private network (Class C)
        if (a === 192 && b === 168) {
            return {
                isPrivate: true,
                range: '192.168.0.0/16',
                type: 'RFC 1918 Private Network (Class C)',
                description: 'Small private network block commonly used in home/small office networks'
            };
        }
        
        // 127.0.0.0/8 - Loopback
        if (a === 127) {
            return {
                isPrivate: true,
                range: '127.0.0.0/8',
                type: 'Loopback Address',
                description: 'Local loopback address (localhost)'
            };
        }
        
        // 169.254.0.0/16 - Link-local
        if (a === 169 && b === 254) {
            return {
                isPrivate: true,
                range: '169.254.0.0/16',
                type: 'Link-Local Address (APIPA)',
                description: 'Automatic Private IP Addressing - typically indicates DHCP failure'
            };
        }
        
        // 0.0.0.0/8 - Reserved
        if (a === 0) {
            return {
                isPrivate: true,
                range: '0.0.0.0/8',
                type: 'Reserved Address',
                description: 'Special use address space'
            };
        }
        
        // 224.0.0.0/4 - Multicast
        if (a >= 224 && a <= 239) {
            return {
                isPrivate: true,
                range: '224.0.0.0/4',
                type: 'Multicast Address',
                description: 'Reserved for multicast groups'
            };
        }
        
        // 240.0.0.0/4 - Reserved
        if (a >= 240) {
            return {
                isPrivate: true,
                range: '240.0.0.0/4',
                type: 'Reserved Address',
                description: 'Reserved for future use'
            };
        }
        
        return false;
    }

    detectCloudSecurityIssues(records, subdomains) {
        const issues = [];
        
        const cloudServices = ['s3', 'bucket', 'storage', 'cdn', 'static', 'assets', 'media', 'backup', 'archive', 'logs', 'temp', 'cache'];
        
        // Check for private/internal IP addresses in subdomains
        for (const subdomain of subdomains) {
            // Check if subdomain has an IP address
            const ipToCheck = subdomain.ip || (subdomain.ipAddresses && subdomain.ipAddresses.length > 0 ? subdomain.ipAddresses[0] : null);
            const subName = subdomain?.subdomain || subdomain?.name || 'unknown';
            
            if (ipToCheck) {
                const privateIPInfo = this.isPrivateIP(ipToCheck);
                if (privateIPInfo && privateIPInfo.isPrivate) {
                    issues.push({
                        type: 'internal_ip_exposure',
                        risk: 'high',
                        description: `Subdomain points to ${privateIPInfo.type}: ${ipToCheck}`,
                        recommendation: 'Internal IP addresses should not be exposed in public DNS. Review network configuration and remove or restrict access to this subdomain.',
                        subdomain: subName,
                        ip: ipToCheck,
                        ipRange: privateIPInfo.range,
                        details: `${privateIPInfo.description}. This exposure in public DNS can reveal internal network topology and may indicate misconfiguration.`
                    });
                }
            }
        }
        
        for (const subdomain of subdomains) {
            const subdomainName = subdomain?.subdomain || subdomain?.name || '';
            if (!subdomainName) continue;
            
            for (const service of cloudServices) {
                if (subdomainName.includes(service)) {
                    issues.push({
                        type: 'exposed_cloud_service',
                        risk: 'medium',
                        description: `Potential exposed cloud service: ${service}`,
                        recommendation: `Verify ${service} service security and access controls`,
                        subdomain: subdomainName
                    });
                }
            }
        }
        
        if (records.CNAME) {
            for (const cnameRecord of records.CNAME) {
                const cnameData = cnameRecord.data.toLowerCase();
                // SECURITY FIX: Use isDomainOrSubdomain to prevent domain confusion attacks
                if (this.isDomainOrSubdomain(cnameData, 's3.amazonaws.com') || 
                    cnameData.includes('.s3.') || 
                    cnameData.includes('.s3-')) {
                    issues.push({
                        type: 's3_bucket_detected',
                        risk: 'medium',
                        description: 'S3 bucket detected - verify access controls',
                        recommendation: 'Check S3 bucket permissions and public access',
                        cname: cnameData
                    });
                }
            }
        }
        
        // Check for direct IP exposure when majority of subdomains use DNS firewalls
        const dnsFirewallPatterns = [
            'cloudflare', 'akamai', 'fastly', 'imperva', 'incapsula',
            'sucuri', 'cloudfront', 'azure front door', 'stackpath',
            'f5 networks', 'barracuda', 'google shield'
        ];
        const dnsFirewallASNs = new Set([
            13335, 209242, 395747, 132892,  // Cloudflare
            16625, 20940, 21357, 21399, 22207,  // Akamai
            54113, 394192,  // Fastly
        ]);
        
        const activeSubdomains = subdomains.filter(s => {
            const ip = s.ip || (s.ipAddresses && s.ipAddresses.length > 0 ? s.ipAddresses[0] : null);
            if (!ip) return false;
            const privateInfo = this.isPrivateIP(ip);
            return !(privateInfo && privateInfo.isPrivate);
        });
        
        if (activeSubdomains.length >= 4) {
            const behindFirewall = [];
            const directExposed = [];
            
            for (const subdomain of activeSubdomains) {
                const vendorName = (subdomain.vendor?.vendor || '').toLowerCase();
                const asnStr = subdomain.asnInfo?.asn || subdomain.vendor?.asn || '';
                const asnMatch = String(asnStr).match(/(\d+)/);
                const asnNum = asnMatch ? parseInt(asnMatch[1]) : 0;
                const category = (subdomain.vendor?.category || '').toLowerCase();
                
                const isFirewalled = category === 'cdn' ||
                    dnsFirewallASNs.has(asnNum) ||
                    dnsFirewallPatterns.some(p => vendorName.includes(p));
                
                if (isFirewalled) {
                    behindFirewall.push(subdomain);
                } else {
                    directExposed.push(subdomain);
                }
            }
            
            const firewallRatio = behindFirewall.length / activeSubdomains.length;
            
            if (firewallRatio >= 0.25 && directExposed.length > 0) {
                const firewallVendors = [...new Set(behindFirewall.map(s => s.vendor?.vendor || 'Unknown'))].join(', ');
                const pct = Math.round(firewallRatio * 100);
                
                for (const subdomain of directExposed) {
                    const subName = subdomain?.subdomain || subdomain?.name || 'unknown';
                    const ip = subdomain.ip || (subdomain.ipAddresses && subdomain.ipAddresses.length > 0 ? subdomain.ipAddresses[0] : 'N/A');
                    const vendor = subdomain.vendor?.vendor || 'Unknown';
                    
                    issues.push({
                        type: 'origin_ip_exposed',
                        risk: 'low',
                        description: `Hosting IP directly exposed (${vendor}) while ${pct}% of subdomains use DNS firewall protection`,
                        recommendation: `Consider routing this subdomain through the same DNS firewall/CDN (${firewallVendors}) used by other subdomains for consistent protection.`,
                        subdomain: subName,
                        ip: ip,
                        details: `${pct}% of active subdomains are behind DNS firewall services (${firewallVendors}), but this subdomain resolves directly to ${vendor} infrastructure at ${ip}, bypassing that protection layer.`
                    });
                }
            }
        }
        
        return issues;
    }

    detectTakeoverFromCNAME(cnameRecords) {
        const takeovers = [];
        const vulnerableServices = [
            'github.io', 'herokuapp.com', 'netlify.app', 'vercel.app', 'surge.sh',
            'readme.io', 'unbouncepages.com', 'firebaseapp.com', 'appspot.com',
            'cloudapp.net', 'azurewebsites.net', 'dokkuapp.com', 'bubble.io',
            'webflow.io', 'squarespace.com', 'wixsite.com', 'tumblr.com',
            'wordpress.com', 'blogspot.com'
        ];

        for (const record of cnameRecords) {
            const cnameTarget = record.data;
            for (const service of vulnerableServices) {
                // SECURITY FIX: Use isDomainOrSubdomain to prevent domain confusion attacks
                if (this.isDomainOrSubdomain(cnameTarget, service)) {
                    takeovers.push({
                        subdomain: record.name,
                        cname: cnameTarget,
                        service: service,
                        risk: 'medium',
                        description: `CNAME points to ${service} - potential takeover target`,
                        type: 'subdomain_takeover'
                    });
                }
            }
        }

        return takeovers;
    }

    // ASN to Vendor mapping for consolidation
    getASNVendorMap() {
        return {
            'Cloudflare': [13335, 209242, 395747, 132892],
            'Amazon': [16509, 14618, 8987, 7224],
            'Google': [15169, 36040, 36384, 36385, 36492, 36561],
            'Microsoft': [8075, 3598, 8068, 8069],
            'Fastly': [54113, 394192],
            'Akamai': [16625, 20940, 21357, 21399, 22207],
            'DigitalOcean': [14061, 46652],
            'Linode': [63949],
            'Vultr': [20473],
            'OVH': [16276],
            'Hetzner': [24940, 213230],
            'Alibaba': [37963, 45102, 45090],
            'Tencent': [45090, 132203],
            'Oracle': [31898, 134141],
            'IBM': [36351, 12182]
        };
    }

    // Extract ASN number from ASN string (e.g., "AS13335 Cloudflare, Inc." => 13335)
    extractASNNumber(asnString) {
        if (!asnString) return null;
        const match = asnString.match(/AS(\d+)/i);
        return match ? parseInt(match[1]) : null;
    }

    // Get vendor name from ASN number
    getVendorFromASN(asnNumber) {
        const asnMap = this.getASNVendorMap();
        for (const [vendor, asns] of Object.entries(asnMap)) {
            if (asns.includes(asnNumber)) {
                return vendor;
            }
        }
        return null;
    }

    // Validate certificates against CAA records
    validateCertificatesAgainstCAA(caaRecords, subdomains) {
        console.log(`🔒 Validating certificates against CAA records...`);
        
        if (!caaRecords || caaRecords.length === 0) {
            console.log(`  ℹ️ No CAA records found - skipping validation`);
            return [];
        }

        // Parse authorized CAs from CAA records
        const authorizedCAs = [];
        for (const record of caaRecords) {
            const caaInfo = this.parseCAARecord(record.data);
            if (caaInfo && (caaInfo.tag === 'issue' || caaInfo.tag === 'issuewild')) {
                if (caaInfo.value && caaInfo.value !== ';') {  // Empty value means no CA is authorized
                    authorizedCAs.push(caaInfo.value.toLowerCase());
                }
            }
        }

        console.log(`  📋 Authorized CAs:`, authorizedCAs);

        if (authorizedCAs.length === 0) {
            console.log(`  ℹ️ No authorized CAs in CAA records - skipping validation`);
            return [];
        }

        // Check each subdomain's certificate issuer
        const violations = [];
        for (const subdomain of subdomains) {
            if (subdomain.certificateInfo && subdomain.certificateInfo.issuer) {
                const issuer = subdomain.certificateInfo.issuer.toLowerCase();
                const subName = subdomain?.subdomain || subdomain?.name || 'unknown';
                
                // Check if issuer matches any authorized CA
                const isAuthorized = authorizedCAs.some(ca => 
                    issuer.includes(ca) || ca.includes(issuer.split('.')[0])
                );

                if (!isAuthorized && issuer !== 'no certificate found' && issuer !== 'no certificate info available') {
                    // Extract CA name from issuer
                    const caMatch = issuer.match(/CN=([^,]+)/);
                    const caName = caMatch ? caMatch[1] : issuer;

                    violations.push({
                        type: 'caa_violation',
                        risk: 'high',
                        description: `Certificate issued by unauthorized CA: ${caName}`,
                        recommendation: `Certificate authority not authorized in CAA records. Update CAA records to authorize ${caName} or use an authorized CA.`,
                        subdomain: subName,
                        issuer: caName,
                        authorizedCAs: authorizedCAs.join(', '),
                        category: 'certificate'
                    });
                }
            }
        }

        console.log(`  ✅ CAA validation complete: ${violations.length} violations found`);
        return violations;
    }

    // Consolidate ASN by vendor
    consolidateASNByVendor(services) {
        console.log(`🔄 Consolidating ASN by vendor...`);
        
        const asnServices = {};
        const otherServices = {};

        // Separate ASN services from others
        for (const [key, service] of Object.entries(services)) {
            if (service.name && service.name.startsWith('AS')) {
                const asnNumber = this.extractASNNumber(service.name);
                if (asnNumber) {
                    asnServices[key] = { ...service, asnNumber };
                } else {
                    otherServices[key] = service;
                }
            } else {
                otherServices[key] = service;
            }
        }

        // Group ASN services by vendor
        const vendorGroups = {};
        for (const [key, service] of Object.entries(asnServices)) {
            const vendor = this.getVendorFromASN(service.asnNumber);
            if (vendor) {
                if (!vendorGroups[vendor]) {
                    vendorGroups[vendor] = [];
                }
                vendorGroups[vendor].push({ key, service });
            } else {
                // No vendor match - keep as-is
                otherServices[key] = service;
            }
        }

        // Create consolidated vendor services
        for (const [vendor, group] of Object.entries(vendorGroups)) {
            if (group.length > 1) {
                // Multiple ASNs for same vendor - consolidate
                const consolidatedKey = `consolidated_${vendor.toLowerCase()}`;
                const totalRecords = group.reduce((sum, item) => sum + (item.service.records?.length || 0), 0);
                const allRecords = group.flatMap(item => item.service.records || []);
                const allSubdomains = [...new Set(group.flatMap(item => item.service.sourceSubdomains || []))];

                otherServices[consolidatedKey] = {
                    originalKey: consolidatedKey,
                    name: vendor,
                    category: group[0].service.category,
                    description: `Infrastructure services (${group.length} ASNs, ${totalRecords} records)`,
                    records: allRecords,
                    recordTypes: [...new Set(group.flatMap(item => item.service.recordTypes || []))],
                    sourceSubdomains: allSubdomains,
                    isConsolidated: true,
                    asnBreakdown: group.map(item => ({
                        asn: item.service.asnNumber,
                        name: item.service.name,
                        recordCount: item.service.records?.length || 0
                    }))
                };
            } else {
                // Single ASN - keep as-is
                otherServices[group[0].key] = group[0].service;
            }
        }

        console.log(`  ✅ Consolidated ${Object.keys(asnServices).length} ASN services into ${Object.keys(vendorGroups).length} vendor groups`);
        return otherServices;
    }

    // Consolidate communication services (SRV records)
    consolidateCommunicationServices(services) {
        console.log(`🔄 Consolidating communication services...`);
        
        const commServices = {};
        const otherServices = {};

        // Find communication services
        for (const [key, service] of Object.entries(services)) {
            if (service.originalKey && service.originalKey.includes('communication-service')) {
                commServices[key] = service;
            } else {
                otherServices[key] = service;
            }
        }

        // Group by protocol (extract protocol from service name)
        const protocolGroups = {};
        for (const [key, service] of Object.entries(commServices)) {
            // Extract protocol from name like "_xmpp-server._tcp" or "_xmpp-client._tcp"
            const match = service.originalKey.match(/_([a-z]+)-(server|client)\._tcp/i);
            if (match) {
                const protocol = match[1].toUpperCase(); // e.g., "XMPP", "SIP"
                if (!protocolGroups[protocol]) {
                    protocolGroups[protocol] = [];
                }
                protocolGroups[protocol].push({ key, service, serviceType: match[2] });
            } else {
                // No protocol match - keep as-is
                otherServices[key] = service;
            }
        }

        // Create consolidated protocol services
        for (const [protocol, group] of Object.entries(protocolGroups)) {
            if (group.length > 1) {
                // Multiple service types for same protocol - consolidate
                const consolidatedKey = `consolidated_comm_${protocol.toLowerCase()}`;
                const totalRecords = group.reduce((sum, item) => sum + (item.service.records?.length || 0), 0);
                const allRecords = group.flatMap(item => item.service.records || []);
                
                otherServices[consolidatedKey] = {
                    originalKey: consolidatedKey,
                    name: `Communication Service (${protocol})`,
                    category: 'communication',
                    description: `${protocol} communication services (${group.length} types, ${totalRecords} targets)`,
                    records: allRecords,
                    recordTypes: ['SRV'],
                    sourceSubdomains: [...new Set(group.flatMap(item => item.service.sourceSubdomains || []))],
                    isConsolidated: true,
                    serviceBreakdown: group.map(item => ({
                        type: item.serviceType,
                        name: item.service.name,
                        recordCount: item.service.records?.length || 0,
                        records: item.service.records || []
                    }))
                };
            } else {
                // Single service type - keep as-is
                otherServices[group[0].key] = group[0].service;
            }
        }

        console.log(`  ✅ Consolidated ${Object.keys(commServices).length} communication services into ${Object.keys(protocolGroups).length} protocol groups`);
        return otherServices;
    }
} 