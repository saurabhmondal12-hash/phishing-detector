"""Generate a SMALL SYNTHETIC dataset to smoke-test the pipeline.
Do NOT use this for real results: replace with PhishTank/Tranco data."""
import random
import pandas as pd

random.seed(0)
legit_domains = ["wikipedia.org", "github.com", "python.org", "bbc.co.uk", "nytimes.com",
                 "stackoverflow.com", "mozilla.org", "apache.org", "nasa.gov", "mit.edu"]
paths = ["", "/", "/about", "/docs/intro", "/news/2024/story", "/products?id=12", "/search?q=cats"]
brands = ["paypal", "apple", "netflix", "amazon", "microsoft", "hdfc", "google"]
words = ["login", "verify", "secure", "update", "account", "confirm"]
tlds = ["xyz", "top", "tk", "click", "ml", "icu"]
rnd = lambda n: "".join(random.choices("abcdefghijklmnopqrstuvwxyz0123456789", k=n))

rows = []
for i in range(1500):
    d = random.choice(legit_domains)
    sub = random.choice(["", "www.", "docs.", "blog."])
    rows.append((f"https://{sub}{d}{random.choice(paths)}", 0))
    rows.append((f"https://{rnd(random.randint(5,10))}.com{random.choice(paths)}", 0))
    b, w, t = random.choice(brands), random.choice(words), random.choice(tlds)
    kind = random.randint(0, 3)
    if kind == 0:
        u = f"http://{b}-{w}-{rnd(4)}.{t}/{w}/index.php?id={rnd(8)}"
    elif kind == 1:
        u = f"http://{b}.{w}.{rnd(6)}.{t}/{rnd(10)}"
    elif kind == 2:
        u = f"http://{random.randint(11,200)}.{random.randint(1,250)}.{random.randint(1,250)}.{random.randint(1,250)}/{b}/{w}.html"
    else:
        u = f"https://{rnd(7)}.com/{b}/{w}?redirect=http://{rnd(6)}.{t}"
    rows.append((u, 1))

pd.DataFrame(rows, columns=["url", "label"]).sample(frac=1, random_state=0).to_csv(
    "data/raw/sample_urls.csv", index=False)
print("wrote data/raw/sample_urls.csv", len(rows))
