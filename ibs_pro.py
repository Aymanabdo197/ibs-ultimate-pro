#!/usr/bin/env python3
import asyncio, aiohttp, sys, re, random, urllib.parse, hashlib
from bs4 import BeautifulSoup
from datetime import datetime
from urllib.parse import urljoin, urlparse
from typing import Dict, List, Optional

TIMEOUT = aiohttp.ClientTimeout(total=10)
USER_AGENTS = ["Mozilla/5.0 Chrome/120.0", "Mozilla/5.0 Safari/605.1"]
MAX_PAGES = 50

class SQLiEngine:
    def __init__(self, session):
        self.session = session

    async def detect(self, url):
        payloads = ["'", '"', "' OR '1'='1"]
        for p in payloads:
            try:
                test_url = url + urllib.parse.quote(p)
                async with self.session.get(test_url) as resp:
                    text = await resp.text()
                if any(e in text.lower() for e in ["sql", "mysql", "syntax", "error"]):
                    return {"type": "SQL Injection", "url": url, "severity": "عالي", "fix": "استخدم Prepared Statements"}
            except:
                pass
        return None

async def check_xss(session, url):
    payloads = ["<script>alert(1)</script>", '"><script>alert(1)</script>']
    for p in payloads:
        try:
            test_url = url + urllib.parse.quote(p)
            async with session.get(test_url) as resp:
                if p in await resp.text():
                    return {"type": "XSS", "url": url, "severity": "متوسط", "fix": "تطهير المدخلات"}
        except:
            pass
    return None

class Crawler:
    def __init__(self, base_url):
        self.base_url = base_url
        self.visited = set()
        self.pages = {}
        self.sem = asyncio.Semaphore(10)

    async def crawl(self):
        print("[*] الزحف...")
        async with aiohttp.ClientSession(timeout=TIMEOUT, headers={"User-Agent": random.choice(USER_AGENTS)}) as s:
            await self._crawl(s, self.base_url, 0)
        print(f"[+] {len(self.pages)} صفحة")

    async def _crawl(self, s, url, depth):
        if depth > 2 or len(self.visited) >= MAX_PAGES or url in self.visited:
            return
        async with self.sem:
            try:
                async with s.get(url) as resp:
                    if resp.status == 200:
                        html = await resp.text()
                        self.visited.add(url)
                        self.pages[url] = html
                        soup = BeautifulSoup(html, "html.parser")
                        tasks = []
                        for a in soup.find_all("a", href=True):
                            href = urljoin(url, a['href'])
                            if urlparse(href).netloc == urlparse(self.base_url).netloc:
                                tasks.append(self._crawl(s, href, depth+1))
                        await asyncio.gather(*tasks)
            except:
                pass

def extract_info(html):
    soup = BeautifulSoup(html, "html.parser")
    title = soup.title.string.strip() if soup.title else ""
    desc = ""
    for m in soup.find_all("meta"):
        if m.get("name","").lower() == "description":
            desc = m.get("content","")
    name = title.split(" - ")[0].split(" | ")[0].strip()
    return {"name": name or "غير معروف", "description": desc or "غير محدد"}

def report(info, findings):
    html = f"""<!DOCTYPE html><html dir="rtl"><head><meta charset="UTF-8"><title>تقرير</title>
<style>body{{font-family:'Segoe UI';background:#f4f6f9;padding:20px}}
.header{{background:linear-gradient(135deg,#667eea,#764ba2);color:white;padding:30px;text-align:center;border-radius:10px}}
.finding{{background:white;margin:10px 0;padding:15px;border-radius:8px;border-right:4px solid #e74c3c}}
</style></head><body>
<div class="header"><h1>تقرير التدقيق الأمني</h1><p>{datetime.now().strftime('%Y-%m-%d')}</p></div>
<h2>{info.get('name')}</h2><p>{info.get('description')}</p>
<h2>الثغرات ({len(findings)})</h2>"""
    for i,f in enumerate(findings):
        html += f"<div class='finding'><h3>{i+1}. {f['type']}</h3><p>{f.get('url')}</p><p><b>الإصلاح:</b> {f.get('fix')}</p></div>"
    html += "</body></html>"
    fn = f"report_{datetime.now().strftime('%Y%m%d_%H%M%S')}.html"
    with open(fn, "w", encoding="utf-8") as f:
        f.write(html)
    print(f"[✓] التقرير: {fn}")

async def main():
    if len(sys.argv) < 2:
        print("python ibs_pro.py <url>")
        sys.exit(1)
    url = sys.argv[1]
    c = Crawler(url)
    await c.crawl()
    info = extract_info(c.pages.get(url, ""))
    print(f"[*] الشركة: {info['name']}")
    findings = []
    async with aiohttp.ClientSession(timeout=TIMEOUT, headers={"User-Agent": random.choice(USER_AGENTS)}) as s:
        sqli = SQLiEngine(s)
        tasks = []
        for u in c.pages:
            if '?' in u:
                tasks.append(sqli.detect(u))
                tasks.append(check_xss(s, u))
        results = await asyncio.gather(*tasks)
        for r in results:
            if r: findings.append(r)
    print(f"[+] {len(findings)} مشكلة")
    report(info, findings)

if __name__ == "__main__":
    asyncio.run(main())
