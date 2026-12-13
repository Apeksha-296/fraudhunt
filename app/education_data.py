"""Curated Scam Education Hub guides for non-technical users."""

from __future__ import annotations

EDUCATION_GUIDES = [
    {
        "id": "phishing",
        "title": "Phishing Links & Emails",
        "category": "Phishing",
        "severity": "High",
        "short_summary": "Fake emails or messages pretending to be your bank, email provider, or courier to steal logins.",
        "how_it_works": "Attackers copy official logos and urgent language ('Verify your account within 2 hours') and send you to a lookalike web address such as 'paypa1-secure-verify.xyz'.",
        "example": "\"Alert: Unusual login detected on your account. Click https://secure-chase-login.top/verify to keep your card active.\"",
        "red_flags": [
            "Lookalike domain names with extra hyphens, swapped letters (0 for o), or unusual endings (.xyz, .top).",
            "Urgent deadlines or threats of account closure.",
            "Generic greetings like 'Dear Customer' instead of your name.",
        ],
        "safety_tips": [
            "Never click login links inside unexpected emails or texts.",
            "Open your browser or official app separately and sign in there.",
            "Turn on app-based two-factor authentication (2FA).",
        ],
    },
    {
        "id": "smishing",
        "title": "SMS Scams & Smishing",
        "category": "SMS / Messaging",
        "severity": "High",
        "short_summary": "Deceptive text messages claiming unpaid tolls, failed parcel deliveries, or suspended bank KYC.",
        "how_it_works": "Because text messages feel personal and concise, scammers use shortened URLs or fake sender IDs to rush you into tapping a link on your phone where the address bar is harder to inspect.",
        "example": "\"USPS/Courier: Your parcel #8492 is on hold due to incomplete address. Update details: bit.ly/parcel-fix-now\"",
        "red_flags": [
            "Shortened links (bit.ly, tinyurl) from an unknown 10-digit phone number.",
            "Requests for a small 'redelivery fee' ($1–$3) designed to capture your credit card.",
            "Bank KYC or tax refund warnings sent via regular mobile numbers.",
        ],
        "safety_tips": [
            "Track packages only on the courier's official website using your order tracking ID.",
            "Never call phone numbers written inside suspicious text messages.",
            "Block and report spam SMS to your mobile carrier.",
        ],
    },
    {
        "id": "fake-jobs",
        "title": "Fake Job & Internship Offers",
        "category": "Employment Fraud",
        "severity": "High",
        "short_summary": "Work-from-home, video-liking, or paid internship scams that demand upfront fees or 'task deposits'.",
        "how_it_works": "Scammers contact students and job seekers on WhatsApp, Telegram, or email offering high daily pay for simple tasks, or a prestigious internship requiring a 'training/certificate fee'.",
        "example": "\"Earn $150/day liking YouTube videos! Message our HR manager on Telegram and pay $25 refundable registration fee.\"",
        "red_flags": [
            "Job interviews conducted solely over Telegram or WhatsApp chat.",
            "Asking for a registration fee, laptop deposit, or 'prepaid task recharge'.",
            "Unreasonably high pay for zero-skill tasks.",
        ],
        "safety_tips": [
            "Never pay money to get a job or internship.",
            "Verify recruiter emails against the company's official career portal.",
            "Ignore unsolicited WhatsApp/Telegram 'part-time task' invites.",
        ],
    },
    {
        "id": "upi-payment",
        "title": "UPI & Payment Request Fraud",
        "category": "Payment Fraud",
        "severity": "Critical",
        "short_summary": "Fake 'receive money' QR codes, UPI collect requests, and manipulated payment screenshots.",
        "how_it_works": "Scammers posing as buyers on marketplaces send a UPI 'Collect Request' or QR code claiming you must scan and enter your PIN to receive payment. Entering your PIN actually sends money out of your account.",
        "example": "\"I sent you $200 on UPI. Scan this QR code and enter your PIN to accept the money into your bank.\"",
        "red_flags": [
            "Anyone telling you to enter a UPI PIN or scan a QR code to RECEIVE money.",
            "Fake payment confirmation screenshots where funds never appear in your actual bank app.",
            "Pressure to act quickly while staying on a phone call.",
        ],
        "safety_tips": [
            "Rule #1: You NEVER need a PIN or QR scan to receive money.",
            "Always verify incoming payments inside your own banking/UPI app balance.",
            "Decline unknown collect requests immediately.",
        ],
    },
    {
        "id": "quishing",
        "title": "QR Code Scams ('Quishing')",
        "category": "QR Code Fraud",
        "severity": "High",
        "short_summary": "Malicious QR codes pasted over parking meters, restaurant menus, or sent in fake refund messages.",
        "how_it_works": "Humans cannot read raw QR squares by eye, so attackers hide phishing websites or outgoing UPI payment requests inside QR codes in emails, PDFs, or stickers.",
        "example": "A sticker placed over a real parking QR code leading to 'park-pay-secure.top' that steals credit cards.",
        "red_flags": [
            "QR codes sent via email/WhatsApp telling you to scan to 'verify account' or 'receive a refund'.",
            "Physical stickers layered on top of printed signs or payment stands.",
            "QR link previews showing unfamiliar domains.",
        ],
        "safety_tips": [
            "Scan suspicious QR images with FraudHunt's QR Scanner first before opening the link.",
            "Inspect the preview URL carefully before tapping through.",
            "Never scan a QR code to receive money.",
        ],
    },
    {
        "id": "fake-websites",
        "title": "Fake Shopping & Clone Websites",
        "category": "Fake Websites",
        "severity": "High",
        "short_summary": "Fraudulent storefronts and cloned bank portals offering extreme discounts or harvesting cards.",
        "how_it_works": "Promoted through social media ads, fake stores advertise 80% off luxury electronics or sneakers, or clone banking portals to capture passwords and card numbers.",
        "example": "A sleek store at 'mega-brand-outlet-sale.shop' selling $900 phones for $99 with bank transfer or card-only checkout.",
        "red_flags": [
            "Prices that look too good to be true (70–90% off popular products).",
            "Missing company address, phone support, or copied Terms pages.",
            "Domain name unrelated to the brand shown on the page.",
        ],
        "safety_tips": [
            "Check the exact domain name in the browser address bar before entering payment info.",
            "Use FraudHunt's Website Scanner before buying from an unfamiliar site.",
            "Prefer payment methods with buyer/chargeback protection rather than direct transfers.",
        ],
    },
    {
        "id": "investment",
        "title": "Investment & Crypto Scams",
        "category": "Financial Fraud",
        "severity": "Critical",
        "short_summary": "'Guaranteed return' trading groups, fake crypto exchanges, and celebrity giveaway scams.",
        "how_it_works": "Victims are added to VIP Telegram/WhatsApp trading groups showing fake profit screenshots. Once you transfer funds to their 'platform', withdrawals are blocked behind endless 'tax' or 'unlock' fees.",
        "example": "\"Join our AI Crypto VIP Signals! Guaranteed 35% weekly profit—zero risk!\"",
        "red_flags": [
            "Promises of 'guaranteed', 'risk-free', or unusually high returns.",
            "Requests to pay extra fees or taxes just to withdraw your own money.",
            "Pressure from an online mentor or romantic match to invest in an obscure app.",
        ],
        "safety_tips": [
            "No legitimate investment guarantees high returns with zero risk.",
            "Verify brokers/exchanges with your country's financial regulator.",
            "Never send money to unlock a stuck withdrawal.",
        ],
    },
    {
        "id": "deepfakes",
        "title": "Deepfake Video & Voice Cloning Scams",
        "category": "AI / Deepfake Fraud",
        "severity": "Critical",
        "short_summary": "AI-altered videos or cloned voices impersonating executives, celebrities, or family members.",
        "how_it_works": "Scammers clone a celebrity's face/voice to promote fake crypto giveaways in video ads, or clone a relative's voice in urgent 'emergency money' calls.",
        "example": "A video ad showing a famous tech founder promising to double any cryptocurrency sent within 30 minutes.",
        "red_flags": [
            "Unnatural blinking, blurry mouth edges, or mismatched lighting around the face.",
            "Urgent requests for crypto, gift cards, or wire transfers over voice/video.",
            "Sensational claims posted from unverified accounts.",
        ],
        "safety_tips": [
            "Use a pre-agreed family 'safe word' for emergency money calls.",
            "Call the person back on their known saved phone number.",
            "Upload suspicious clips to FraudHunt's Video Scanner for frame & metadata cues.",
        ],
    },
    {
        "id": "tech-support",
        "title": "Tech Support & Remote Access Scams",
        "category": "Tech Support",
        "severity": "High",
        "short_summary": "Fake virus pop-ups or callers pretending to be Microsoft, Apple, or bank IT support.",
        "how_it_works": "A loud browser pop-up claims your computer is infected and tells you to call a toll-free number. The scammer asks you to install remote-access software (AnyDesk, TeamViewer) and then steals banking sessions.",
        "example": "\"Windows Defender Alert: Trojan detected! Call +1-800-XXX-XXXX immediately and install AnyDesk for repair.\"",
        "red_flags": [
            "Full-screen browser warnings demanding you call a phone number.",
            "Unsolicited callers asking you to install AnyDesk, TeamViewer, or QuickSupport.",
            "Demands for payment via gift cards, crypto, or wire transfer.",
        ],
        "safety_tips": [
            "Close the browser tab; real OS alerts never show toll-free support numbers.",
            "Never grant remote screen control to someone who contacted you unexpectedly.",
            "Uninstall any remote tool immediately if you already installed one, and contact your bank.",
        ],
    },
    {
        "id": "otp-fraud",
        "title": "OTP & Account Takeover Fraud",
        "category": "OTP Fraud",
        "severity": "Critical",
        "short_summary": "Tricks designed to make you read back a 6-digit verification code or SIM/WhatsApp login code.",
        "how_it_works": "A scammer triggers a password reset or bank transaction on your account, then calls pretending to be customer support, a delivery driver, or even a friend asking you to read back the code.",
        "example": "\"Hi, this is your bank fraud team. To cancel the $500 charge, read back the 6-digit OTP just sent to your phone.\"",
        "red_flags": [
            "Anyone asking for an OTP to 'cancel' a transaction, 'verify' a refund, or 'help' a friend.",
            "Receiving unexpected OTP SMS messages you did not request.",
            "High urgency demanding the code before it expires in 60 seconds.",
        ],
        "safety_tips": [
            "Never share an OTP or verification code with ANYONE—not even bank staff or friends over chat.",
            "Read the full OTP SMS carefully; it usually states what action the code authorizes.",
            "If you receive unrequested OTPs, change your account password right away.",
        ],
    },
    {
        "id": "social-media",
        "title": "Social Media & Impersonation Scams",
        "category": "Social Media",
        "severity": "Medium",
        "short_summary": "Hacked friend accounts asking for emergency cash, fake brand giveaways, and account-verified scams.",
        "how_it_works": "Attackers compromise or clone a friend's Instagram/Facebook account and message contacts asking for urgent loans or asking them to vote in a contest (which steals your login too).",
        "example": "\"Hey! Can you help me win this ambassador contest? Just click this link and log in with Instagram to vote!\"",
        "red_flags": [
            "A friend suddenly messaging about urgent money, crypto, or voting links.",
            "Direct messages claiming your account violated copyright and will be deleted unless you log in via a link.",
            "Unverified giveaway accounts asking for shipping fees.",
        ],
        "safety_tips": [
            "Call or message your friend through another channel before sending money.",
            "Never enter your social media password on a third-party 'voting' or 'appeal' page.",
            "Enable 2FA on all social accounts.",
        ],
    },
]


def search_education_guides(query: str = "", category: str = "") -> list[dict]:
    """Filter scam education guides by search text and optional category."""
    q = query.strip().lower()
    cat = category.strip().lower()
    results = []
    for guide in EDUCATION_GUIDES:
        if cat and cat != "all" and guide["category"].lower() != cat:
            continue
        if q:
            haystack = " ".join([
                guide["title"],
                guide["category"],
                guide["short_summary"],
                guide["how_it_works"],
                guide["example"],
                *guide["red_flags"],
                *guide["safety_tips"],
            ]).lower()
            if q not in haystack:
                continue
        results.append(guide)
    return results
