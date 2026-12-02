# Data

Place your dataset at `data/raw/urls.csv` with two columns:

| url | label |
|-----|-------|
| http://paypa1-secure-login.xyz/verify | 1 |
| https://www.wikipedia.org/ | 0 |

`label`: 1 = phishing, 0 = legitimate.

## Where to get URLs
- Phishing: PhishTank (https://phishtank.org/developer_info.php), OpenPhish feed
- Legitimate: Tranco list (https://tranco-list.eu/)
- Ready-made: Kaggle "phishing URL dataset", UCI Phishing Websites

Tip: Tranco gives bare domains. Prefix with `https://` and, if possible, crawl a
few real paths so legitimate URLs aren't always bare homepages. Otherwise the
model learns "has a path = phishing" (dataset bias).
