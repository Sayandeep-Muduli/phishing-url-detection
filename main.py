import time
import re
from urllib.parse import urlparse
import pandas as pd
from sklearn.ensemble import RandomForestClassifier

class URLLexicalExtractor:
    SUSPICIOUS_KEYWORDS = ['login', 'verify', 'account', 'banking', 'secure', 'update', 'paypal', 'admin', 'phish', 'claim', 'free']

    def extract(self, url: str) -> list:
        if not isinstance(url, str):
            url = str(url or "")
        clean_url = url.strip()
        if clean_url and "://" not in clean_url and not clean_url.startswith("//"):
            clean_url = "http://" + clean_url
        parsed = urlparse(clean_url)
        netloc = parsed.netloc or parsed.path
        host = netloc.split('@')[-1].split(':')[0]
        url_len = len(url)
        domain_len = len(netloc)
        path_len = len(parsed.path)
        num_dots = url.count('.')
        num_hyphens = url.count('-')
        num_slash = url.count('/')
        subdomain_cnt = max(0, len(host.split('.')) - 2)
        has_ip = 1 if re.match(r'^\d{1,3}(\.\d{1,3}){3}$', host) else 0
        has_keyword = 1 if any(kw in url.lower() for kw in self.SUSPICIOUS_KEYWORDS) else 0

        return [url_len, domain_len, path_len, num_dots, num_hyphens, num_slash, subdomain_cnt, has_ip, has_keyword]

extractor = URLLexicalExtractor()
raw_data = [
    ("https://www.google.com", 0),
    ("https://www.wikipedia.org", 0),
    ("https://en.wikipedia.org/wiki/Main_Page", 0),
    ("https://en.wikipedia.org/wiki/Computer_science", 0),
    ("https://github.com/profile", 0),
    ("https://github.com/torvalds/linux/blob/master/README.md", 0),
    ("https://developer.mozilla.org/en-US/docs/Web/JavaScript", 0),
    ("https://news.ycombinator.com/item?id=12345678", 0),
    ("https://www.youtube.com/watch?v=dQw4w9WgXcQ", 0),
    ("https://amazon.com/dp/B08N5WRWNW", 0),
    ("http://192.168.1.1/login.bank.secure.com/verify", 1),
    ("http://paypal-security-update-account.com/login", 1),
    ("http://free-gift-cards-claim-now.xyz/account", 1),
    ("http://192.168.0.1/verify-banking-account-login", 1),
    ("http://192.168.1.1/admin/login", 1),
    ("http://phish-verify-bank.com/login", 1),
    ("http://paypal.security-alert-user-action.top/verify", 1),
    ("http://appleid.apple.com-verify-account.info/auth", 1),
    ("http://netflix-billing-update-needed.com/login", 1),
    ("http://banking-secure-login-online.net/auth/verify", 1),
]

X = [extractor.extract(url) for url, _ in raw_data]
y = [label for _, label in raw_data]
model = RandomForestClassifier(n_estimators=25, random_state=42)
model.fit(X, y)


def test_url(target_url: str):
    start = time.time()
    feats = extractor.extract(target_url)
    pred = model.predict([feats])[0]
    prob = model.predict_proba([feats])[0][pred]
    latency = (time.time() - start) * 1000
    
    status = "🚨 MALICIOUS" if pred == 1 else "✅ SAFE"
    print("\n" + "-"*50)
    print(f"Target URL : {target_url}")
    print(f"Result     : {status} (Confidence: {prob*100:.1f}%)")
    print(f"Latency    : {latency:.2f} ms")
    print("-"*50)

if __name__ == "__main__":
    print("="*60)
    print("  LIVE DEMO: ML-BASED PRE-CLICK THREAT DETECTION  ")
    print("="*60)
    
    test_url("https://tranco-list.eu/top-1m")
    test_url("http://192.168.0.1/verify-banking-account-login")