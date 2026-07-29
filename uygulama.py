"""
Web Guvenlik Maruziyet Tarayicisi
--------------------------------------------
Bir domain/URL girildiginde:
  1) robots.txt kurallarina uyumlu, hiz sinirli bir yuzeysel tarama yapar
  2) Yanitlardaki guvenlik basliklarini (HSTS, CSP, X-Frame-Options vb.) analiz eder
  3) Sitenin kullandigi bot yonetimi / CDN platformunu (Cloudflare, Akamai, DataDome,
     PerimeterX/HUMAN, Sucuri vb.) HTTP baslik/cerez imzalarindan tespit eder
  4) TLS sertifikasinin gecerliligini ve kalan gunlerini kontrol eder
  5) Sunucu/CMS/framework parmak izini (footprinting) HTTP basligi ve HTML icerigine
     bakarak tahmin eder (OWASP OAT-018 Footprinting konseptiyle iliskili)
  6) E-posta sahteciligine karsi SPF ve DMARC DNS kayitlarinin varligini kontrol eder
  7) Yaygin/bilinen bir port listesinde (80,443,22,21,25,3306,3389,8080,8443) pasif
     TCP baglanti testi yapar (banner grabbing veya exploit YOK)
  8) Bulgulari tek bir "Guvenlik Basligi Skoru" ve JSON/PDF raporunda birlestirir

ETIK KULLANIM UYARISI:
  Bu arac sadece PASIF/gozlemsel kontroller yapar (guvenlik basligi okuma, TLS bilgisi,
  HTTP parmak izi, DNS TXT sorgusu, basit TCP baglanti testi) - hicbir sekilde saldiri,
  exploit veya yetkisiz erisim denemesi icermez. Port kontrolu bile sadece "acik mi
  kapali mi" bilgisini olcer, servis surumunu veya zafiyetini sorgulamaz.
  Yalniz sahibi oldugunuz veya yazili test izniniz olan alan adlarinda kullanin.

Gereksinimler:
    pip install requests dnspython fpdf2
    (dnspython olmadan SPF/DMARC sekmesi, fpdf2 olmadan PDF rapor devre disi kalir;
     uygulamanin geri kalani yine calisir)
"""

import json
import os
import queue
import re
import socket
import ssl
import threading
import time
from datetime import datetime
from urllib.parse import urljoin, urlparse
from urllib.robotparser import RobotFileParser

import tkinter as tk
from tkinter import ttk, filedialog, messagebox

try:
    import requests
except ImportError:
    raise SystemExit(
        "Gerekli kutuphane eksik. Once terminalde su komutu calistirin:\n"
        "    pip install requests"
    )

try:
    import dns.resolver
    HAVE_DNSPYTHON = True
except ImportError:
    HAVE_DNSPYTHON = False

try:
    from fpdf import FPDF
    HAVE_FPDF = True
except ImportError:
    HAVE_FPDF = False

USER_AGENT = "ProudSecMaruziyetTarayici/1.0 (+egitim ve guvenlik degerlendirmesi amacli)"
REQUEST_TIMEOUT = 8
PORT_TIMEOUT = 1.2

COMMON_PORTS = [
    (21, "FTP"), (22, "SSH"), (25, "SMTP"), (80, "HTTP"), (443, "HTTPS"),
    (3306, "MySQL"), (3389, "RDP"), (8080, "HTTP-Alt"), (8443, "HTTPS-Alt"),
]

TECH_SERVER_SIGNATURES = [
    ("nginx", "Web Sunucusu", "nginx"),
    ("apache", "Web Sunucusu", "Apache"),
    ("microsoft-iis", "Web Sunucusu", "Microsoft IIS"),
    ("litespeed", "Web Sunucusu", "LiteSpeed"),
    ("cloudflare", "Altyapı / CDN", "Cloudflare"),
]
TECH_POWEREDBY_SIGNATURES = [
    ("php", "Sunucu Dili", "PHP"),
    ("asp.net", "Sunucu Dili", "ASP.NET"),
    ("express", "Framework", "Express (Node.js)"),
]
TECH_HTML_SIGNATURES = [
    ("wp-content", "CMS", "WordPress"),
    ("wp-includes", "CMS", "WordPress"),
    ("joomla", "CMS", "Joomla"),
    ("drupal.settings", "CMS", "Drupal"),
    ("/sites/default/files", "CMS", "Drupal"),
    ("cdn.shopify.com", "E-ticaret Platformu", "Shopify"),
    ("static.wixstatic.com", "Website Builder", "Wix"),
    ("squarespace", "Website Builder", "Squarespace"),
    ("__next_data__", "Frontend Framework", "Next.js"),
    ("window.__nuxt__", "Frontend Framework", "Nuxt.js"),
    ("ng-version", "Frontend Framework", "Angular"),
    ("data-reactroot", "Frontend Framework", "React (olası)"),
]

# ---------------------------------------------------------------------
# CVE eslestirme: NVD (National Vulnerability Database) - NIST'in resmi,
# ucretsiz API'si. API anahtari gerektirmez ama anahtarsiz kullanimda hiz
# siniri var (~5 istek / 30 saniye), bu yuzden aramalar arasina bekleme
# koyuyoruz ve sorgu sayisini sinirliyoruz.
# ---------------------------------------------------------------------
NVD_API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
NVD_RATE_LIMIT_DELAY = 6  # saniye - anahtarsiz kullanimda guvenli aralik
VERSION_RE = re.compile(r"(\d+(?:\.\d+){1,3})")


def _extract_version(text):
    """Bir metin icinde gecen ilk surum numarasini (orn. '1.18.0') bulur."""
    if not text:
        return ""
    m = VERSION_RE.search(text)
    return m.group(1) if m else ""


def check_cves(tech_name, version="", max_results=3):
    """NVD uzerinde teknoloji adi (+ varsa surum) ile anahtar kelime aramasi yapar.

    ONEMLI: Bu bir KANIT degildir. Anahtar kelime eslesmesi, sitenin gercekten
    bu CVE'lere karsi savunmasiz oldugunu GOSTERMEZ - sadece dikkat edilmesi
    gereken, ayni teknoloji/surum adiyla iliskili bilinen kayitlari listeler.
    Kesin dogrulama icin surum bilgisinin manuel teyidi ve gercek bir zafiyet
    testi gerekir. Bu fonksiyon hicbir exploit denemez, sadece herkese acik
    NVD veritabanini okur.
    """
    query = f"{tech_name} {version}".strip()
    try:
        resp = requests.get(
            NVD_API_URL,
            params={"keywordSearch": query, "resultsPerPage": max_results},
            headers={"User-Agent": USER_AGENT},
            timeout=REQUEST_TIMEOUT,
        )
    except requests.exceptions.RequestException as e:
        return {"query": query, "error": f"NVD API'ye erişilemedi: {e}", "results": []}

    if resp.status_code in (403, 429):
        return {"query": query, "error": "NVD API hız sınırına takıldı (anahtarsız kullanımda istek hakkı sınırlı).", "results": []}
    try:
        resp.raise_for_status()
        data = resp.json()
    except (requests.exceptions.RequestException, ValueError) as e:
        return {"query": query, "error": f"NVD yanıtı işlenemedi: {e}", "results": []}

    results = []
    for item in data.get("vulnerabilities", []):
        cve = item.get("cve", {})
        cve_id = cve.get("id", "?")
        descriptions = cve.get("descriptions", [])
        desc = next((d.get("value", "") for d in descriptions if d.get("lang") == "en"), "")
        if len(desc) > 150:
            desc = desc[:150] + "…"

        severity, score = "-", "-"
        metrics = cve.get("metrics", {})
        for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
            metric_list = metrics.get(key)
            if metric_list:
                cvss_data = metric_list[0].get("cvssData", {})
                score = cvss_data.get("baseScore", "-")
                severity = cvss_data.get("baseSeverity") or metric_list[0].get("baseSeverity", "-")
                break

        results.append({"cve_id": cve_id, "severity": severity, "score": score, "description": desc})

    return {"query": query, "total": data.get("totalResults", 0), "results": results, "error": None}

SECURITY_HEADERS = [
    ("Strict-Transport-Security", "HSTS", "Tarayicinin siteye sadece HTTPS uzerinden baglanmasini zorunlu kilar.", 15),
    ("Content-Security-Policy", "CSP", "XSS ve veri enjeksiyonu saldirilarina karsi kaynak kisitlamasi saglar.", 15),
    ("X-Content-Type-Options", "MIME Sniffing Korumasi", "Tarayicinin dosya turunu yanlis yorumlamasini engeller (nosniff).", 8),
    ("X-Frame-Options", "Clickjacking Korumasi", "Sitenin baska bir sayfada iframe icine gizlice yerlestirilmesini engeller.", 8),
    ("Referrer-Policy", "Referrer Politikasi", "Baska sitelere gecerken hangi bilginin sizacagini kontrol eder.", 5),
    ("Permissions-Policy", "Izin Politikasi", "Kamera/mikrofon/konum gibi tarayici API'lerine erisimi kisitlar.", 5),
]

# (imza_dizesi, hangi_kaynakta, saglayici_adi)
BOT_MANAGEMENT_SIGNATURES = [
    ("cf-ray", "header", "Cloudflare Bot Management"),
    ("cf-cache-status", "header", "Cloudflare (CDN/Cache)"),
    ("x-akamai", "header", "Akamai Bot Manager"),
    ("akamaighost", "server", "Akamai Bot Manager"),
    ("x-datadome", "header", "DataDome"),
    ("datadome", "cookie", "DataDome"),
    ("x-px", "header", "PerimeterX (HUMAN Security)"),
    ("_px", "cookie", "PerimeterX (HUMAN Security)"),
    ("x-sucuri-id", "header", "Sucuri (CDN/WAF)"),
    ("incap_ses", "cookie", "Imperva Incapsula"),
    ("x-iinfo", "header", "Imperva Incapsula"),
]


def log_ts():
    return datetime.now().strftime("%H:%M:%S")


class ScanEngine:
    def __init__(self, target_url, max_pages, delay, respect_robots, log_queue, stop_event):
        self.target_url = target_url.strip()
        if not self.target_url.startswith("http"):
            self.target_url = "https://" + self.target_url
        parsed = urlparse(self.target_url)
        self.domain = parsed.netloc
        self.scheme = parsed.scheme or "https"

        self.max_pages = max_pages
        self.delay = delay
        self.respect_robots = respect_robots
        self.log_queue = log_queue
        self.stop_event = stop_event

        self.visited = set()
        self.pages = []            # [{url, status, title}]
        self.collected_headers = {}   # merged headers seen across responses (first-seen wins)
        self.collected_cookies = set()
        self.homepage_html = ""    # first successfully fetched page's HTML, used for tech fingerprinting
        self.robot_parser = None
        self.disallowed_sample = []

    def log(self, msg, level="info"):
        self.log_queue.put(("log", msg, level))

    # ---------- robots.txt ----------
    def load_robots(self):
        robots_url = f"{self.scheme}://{self.domain}/robots.txt"
        rp = RobotFileParser()
        try:
            rp.set_url(robots_url)
            rp.read()
            self.robot_parser = rp
            self.log(f"robots.txt yuklendi: {robots_url}")
            try:
                entries = getattr(rp, "entries", [])
                for e in entries:
                    for rule in getattr(e, "rulelines", []):
                        if not rule.allowance and len(self.disallowed_sample) < 8:
                            self.disallowed_sample.append(rule.path)
            except Exception:
                pass
        except Exception as e:
            self.log(f"robots.txt okunamadi ({e}) - devam ediliyor", "warn")
            self.robot_parser = None

    def allowed(self, url):
        if not self.respect_robots or self.robot_parser is None:
            return True
        try:
            return self.robot_parser.can_fetch(USER_AGENT, url)
        except Exception:
            return True

    # ---------- crawl ----------
    def same_domain(self, url):
        return urlparse(url).netloc == self.domain

    def crawl(self):
        queue_list = [self.target_url]
        while queue_list and len(self.visited) < self.max_pages:
            if self.stop_event.is_set():
                self.log("Tarama kullanici tarafindan durduruldu.", "warn")
                break
            url = queue_list.pop(0)
            if url in self.visited:
                continue
            if not self.allowed(url):
                self.log(f"[ATLANDI - robots.txt] {url}", "warn")
                self.visited.add(url)
                continue
            try:
                self.log(f"Taraniyor: {url}")
                resp = requests.get(url, headers={"User-Agent": USER_AGENT}, timeout=REQUEST_TIMEOUT)
                title = self._extract_title(resp.text)
                self.pages.append({"url": url, "status": resp.status_code, "title": title})
                self.log_queue.put(("page", {"url": url, "status": resp.status_code, "title": title}))

                if not self.homepage_html and resp.text:
                    self.homepage_html = resp.text

                for k, v in resp.headers.items():
                    if k.lower() not in {kk.lower() for kk in self.collected_headers}:
                        self.collected_headers[k] = v
                for c in resp.cookies:
                    self.collected_cookies.add(c.name.lower())
                # also capture Set-Cookie raw header names in case cookiejar misses attrs
                raw_set_cookie = resp.headers.get("Set-Cookie", "")
                if raw_set_cookie:
                    self.collected_cookies.add(raw_set_cookie.split("=")[0].strip().lower())

                self.visited.add(url)

                if len(self.visited) < self.max_pages:
                    for link in self._extract_links(url, resp.text):
                        if link not in self.visited and link not in queue_list and self.same_domain(link):
                            queue_list.append(link)

            except requests.exceptions.RequestException as e:
                self.log(f"[HATA] {url} -> {e}", "danger")
                self.visited.add(url)

            time.sleep(self.delay)

    def _extract_title(self, html):
        try:
            start = html.lower().find("<title")
            if start == -1:
                return "(basliksiz)"
            start = html.find(">", start) + 1
            end = html.lower().find("</title>", start)
            return html[start:end].strip()[:80] if end != -1 else "(basliksiz)"
        except Exception:
            return "(basliksiz)"

    def _extract_links(self, base_url, html):
        links = []
        try:
            lower = html.lower()
            idx = 0
            while True:
                idx = lower.find("href=", idx)
                if idx == -1:
                    break
                quote = html[idx + 5]
                end = html.find(quote, idx + 6)
                href = html[idx + 6:end]
                idx = end + 1
                if href and not href.startswith("#") and not href.startswith("javascript:"):
                    links.append(urljoin(base_url, href).split("#")[0])
        except Exception:
            pass
        return links

    # ---------- header analysis ----------
    def analyze_headers(self):
        lower_headers = {k.lower(): v for k, v in self.collected_headers.items()}
        results = []
        score = 100
        for header, label, desc, penalty in SECURITY_HEADERS:
            present = header.lower() in lower_headers
            value = lower_headers.get(header.lower(), "")
            if not present:
                score -= penalty
            results.append({
                "header": header, "label": label, "desc": desc,
                "present": present, "value": value, "penalty": penalty,
            })
        return results, max(0, score)

    # ---------- bot management detection ----------
    def detect_bot_management(self):
        lower_headers = {k.lower(): v.lower() for k, v in self.collected_headers.items()}
        header_blob = " ".join(f"{k}:{v}" for k, v in lower_headers.items())
        cookie_blob = " ".join(self.collected_cookies)
        server_val = lower_headers.get("server", "")

        found = []
        for sig, source, provider in BOT_MANAGEMENT_SIGNATURES:
            hit = False
            evidence = ""
            if source == "header" and sig in header_blob:
                hit = True
                evidence = f"HTTP başlığında '{sig}' tespit edildi"
            elif source == "cookie" and sig in cookie_blob:
                hit = True
                evidence = f"Çerezlerde '{sig}' desenine rastlandı"
            elif source == "server" and sig in server_val:
                hit = True
                evidence = f"Server başlığı: '{server_val}'"
            if hit:
                found.append({"provider": provider, "evidence": evidence})

        # de-duplicate by provider
        seen = set()
        unique = []
        for f in found:
            if f["provider"] not in seen:
                seen.add(f["provider"])
                unique.append(f)
        return unique

    # ---------- TLS ----------
    def check_tls(self):
        host = self.domain.split(":")[0]
        try:
            ctx = ssl.create_default_context()
            with socket.create_connection((host, 443), timeout=REQUEST_TIMEOUT) as sock:
                with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                    cert = ssock.getpeercert()
            not_after = datetime.strptime(cert["notAfter"], "%b %d %H:%M:%S %Y %Z")
            days_left = (not_after - datetime.utcnow()).days
            issuer = dict(x[0] for x in cert.get("issuer", []))
            return {
                "valid": True,
                "issuer": issuer.get("organizationName", issuer.get("commonName", "Bilinmiyor")),
                "not_after": not_after.strftime("%d.%m.%Y"),
                "days_left": days_left,
            }
        except Exception as e:
            return {"valid": False, "error": str(e)}

    # ---------- technology / CMS fingerprinting (OWASP OAT-018 ile ilişkili) ----------
    def detect_technology(self):
        findings = []
        lower_headers = {k.lower(): v.lower() for k, v in self.collected_headers.items()}
        server_val = lower_headers.get("server", "")
        powered_by = lower_headers.get("x-powered-by", "")
        raw_html = self.homepage_html or ""
        html_blob = raw_html.lower()

        gen_match = re.search(r'<meta[^>]+name=["\']generator["\'][^>]+content=["\']([^"\']+)["\']',
                               raw_html, re.IGNORECASE)
        generator_content = gen_match.group(1) if gen_match else ""

        for needle, cat, name in TECH_SERVER_SIGNATURES:
            if needle in server_val:
                findings.append({"category": cat, "name": name, "version": _extract_version(server_val),
                                  "evidence": f"Server başlığı: '{server_val}'"})
        for needle, cat, name in TECH_POWEREDBY_SIGNATURES:
            if needle in powered_by:
                findings.append({"category": cat, "name": name, "version": _extract_version(powered_by),
                                  "evidence": f"X-Powered-By: '{powered_by}'"})
        for needle, cat, name in TECH_HTML_SIGNATURES:
            if needle in html_blob:
                version = _extract_version(generator_content) if name.lower() in generator_content.lower() else ""
                findings.append({"category": cat, "name": name, "version": version,
                                  "evidence": f"HTML içinde '{needle}' deseni bulundu"})

        seen, unique = set(), []
        for f in findings:
            if f["name"] not in seen:
                seen.add(f["name"])
                unique.append(f)
        return unique

    # ---------- email security: SPF / DMARC ----------
    def check_email_security(self):
        result = {
            "available": HAVE_DNSPYTHON,
            "spf": {"present": False, "record": ""},
            "dmarc": {"present": False, "record": ""},
        }
        if not HAVE_DNSPYTHON:
            self.log("dnspython kurulu değil - SPF/DMARC kontrolü atlanıyor (pip install dnspython)", "warn")
            return result

        host = self.domain.split(":")[0]
        try:
            answers = dns.resolver.resolve(host, "TXT", lifetime=5)
            for rdata in answers:
                txt = str(rdata).strip('"')
                if "v=spf1" in txt.lower():
                    result["spf"] = {"present": True, "record": txt}
                    break
        except Exception as e:
            self.log(f"SPF sorgusu başarısız: {e}", "warn")

        try:
            answers = dns.resolver.resolve(f"_dmarc.{host}", "TXT", lifetime=5)
            for rdata in answers:
                txt = str(rdata).strip('"')
                if "v=dmarc1" in txt.lower():
                    result["dmarc"] = {"present": True, "record": txt}
                    break
        except Exception as e:
            self.log(f"DMARC sorgusu başarısız: {e}", "warn")

        return result

    # ---------- passive port check ----------
    def scan_ports(self):
        host = self.domain.split(":")[0]
        results = []
        for port, service in COMMON_PORTS:
            if self.stop_event.is_set():
                break
            is_open = False
            try:
                with socket.create_connection((host, port), timeout=PORT_TIMEOUT):
                    is_open = True
            except Exception:
                is_open = False
            results.append({"port": port, "service": service, "open": is_open})
            self.log(f"Port {port} ({service}): {'AÇIK' if is_open else 'kapalı / erişilemiyor'}")
        return results

    # ---------- run ----------
    def run(self):
        self.log(f"=== Tarama basliyor: {self.target_url} ===")
        self.load_robots()
        self.crawl()
        header_results, header_score = self.analyze_headers()
        bot_mgmt = self.detect_bot_management()
        tls_info = self.check_tls()
        tech_results = self.detect_technology()

        self.log("İlgili CVE kayıtları NVD (National Vulnerability Database) üzerinde aranıyor...")
        cve_results = []
        # Cok fazla sorgu NVD'nin anahtarsiz hiz sinirina takilir, bu yuzden en
        # fazla 2 teknolojiyi kontrol ediyoruz. Genel altyapi (CDN gibi) yerine
        # daha spesifik olan CMS/dil/framework tespitlerine oncelik veriyoruz.
        priority_cats = {"CMS", "Sunucu Dili", "Web Sunucusu", "Frontend Framework"}
        candidates = [t for t in tech_results if t["category"] in priority_cats][:2]
        for i, tech in enumerate(candidates):
            if self.stop_event.is_set():
                break
            label = f"{tech['name']} {tech['version']}".strip()
            self.log(f"NVD sorgusu: {label}")
            cve_result = check_cves(tech["name"], tech.get("version", ""))
            cve_result["technology"] = label
            cve_results.append(cve_result)
            if cve_result.get("error"):
                self.log(f"CVE sorgusu başarısız: {cve_result['error']}", "warn")
            elif not cve_result["results"]:
                self.log(f"'{label}' için bilinen bir CVE kaydı bulunamadı.")
            else:
                self.log(f"'{label}' için {len(cve_result['results'])} olası CVE kaydı bulundu.", "warn")
            if i < len(candidates) - 1:
                self.log(f"NVD hız sınırına uymak için {NVD_RATE_LIMIT_DELAY} saniye bekleniyor...")
                time.sleep(NVD_RATE_LIMIT_DELAY)

        self.log("E-posta güvenliği (SPF/DMARC) kontrol ediliyor...")
        email_security = self.check_email_security()
        self.log("Yaygın portlar kontrol ediliyor (pasif TCP bağlantı testi)...")
        port_results = self.scan_ports()
        self.log(f"=== Tarama tamamlandi: {len(self.pages)} sayfa islendi ===")
        self.log_queue.put(("done", {
            "header_results": header_results,
            "header_score": header_score,
            "bot_mgmt": bot_mgmt,
            "tls_info": tls_info,
            "tech_results": tech_results,
            "cve_results": cve_results,
            "email_security": email_security,
            "port_results": port_results,
            "disallowed_sample": self.disallowed_sample,
            "domain": self.domain,
            "page_count": len(self.pages),
        }))


class ScannerApp(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("Web Güvenlik Maruziyet Tarayıcısı")
        self.geometry("1040x700")
        self.minsize(920, 620)

        self.log_queue = queue.Queue()
        self.stop_event = threading.Event()
        self.last_report = None

        self._build_ui()
        self.after(150, self._poll_queue)

    # ---------- UI ----------
    def _build_ui(self):
        pad = {"padx": 10, "pady": 6}

        top = ttk.Frame(self)
        top.pack(fill="x", padx=10, pady=4)
        ttk.Label(top, text="Hedef Domain / URL:").grid(row=0, column=0, sticky="w")
        self.url_entry = ttk.Entry(top, width=42)
        self.url_entry.insert(0, "example.com")
        self.url_entry.grid(row=0, column=1, padx=6)

        ttk.Label(top, text="Maks. Sayfa:").grid(row=0, column=2, sticky="w")
        self.max_pages_var = tk.IntVar(value=8)
        ttk.Spinbox(top, from_=1, to=50, textvariable=self.max_pages_var, width=5).grid(row=0, column=3, padx=4)

        ttk.Label(top, text="Gecikme (sn):").grid(row=0, column=4, sticky="w")
        self.delay_var = tk.DoubleVar(value=1.0)
        ttk.Spinbox(top, from_=0.3, to=5.0, increment=0.2, textvariable=self.delay_var, width=5).grid(row=0, column=5, padx=4)

        self.robots_var = tk.BooleanVar(value=True)
        ttk.Checkbutton(top, text="robots.txt'ye uy", variable=self.robots_var).grid(row=0, column=6, padx=8)

        self.start_btn = ttk.Button(top, text="Taramayı Başlat", command=self.start_scan)
        self.start_btn.grid(row=0, column=7, padx=6)
        self.stop_btn = ttk.Button(top, text="Durdur", command=self.stop_scan, state="disabled")
        self.stop_btn.grid(row=0, column=8, padx=4)
        self.export_btn = ttk.Button(top, text="JSON Kaydet", command=self.export_report, state="disabled")
        self.export_btn.grid(row=0, column=9, padx=4)
        self.export_pdf_btn = ttk.Button(top, text="PDF Rapor", command=self.export_pdf, state="disabled")
        self.export_pdf_btn.grid(row=0, column=10, padx=4)

        self.notebook = ttk.Notebook(self)
        self.notebook.pack(fill="both", expand=True, padx=10, pady=6)

        self.tab_summary = ttk.Frame(self.notebook)
        self.tab_headers = ttk.Frame(self.notebook)
        self.tab_botmgmt = ttk.Frame(self.notebook)
        self.tab_tech = ttk.Frame(self.notebook)
        self.tab_cve = ttk.Frame(self.notebook)
        self.tab_email = ttk.Frame(self.notebook)
        self.tab_ports = ttk.Frame(self.notebook)
        self.tab_tls = ttk.Frame(self.notebook)
        self.tab_pages = ttk.Frame(self.notebook)
        self.tab_log = ttk.Frame(self.notebook)
        for tab, name in [
            (self.tab_summary, "Özet"), (self.tab_headers, "Güvenlik Başlıkları"),
            (self.tab_botmgmt, "Bot Yönetimi Tespiti"), (self.tab_tech, "Teknoloji Tespiti"),
            (self.tab_cve, "CVE Eşleştirmesi"),
            (self.tab_email, "E-posta Güvenliği"), (self.tab_ports, "Port Taraması"),
            (self.tab_tls, "TLS Sertifikası"), (self.tab_pages, "Taranan Sayfalar"), (self.tab_log, "Log"),
        ]:
            self.notebook.add(tab, text=name)

        self._build_summary_tab()
        self._build_headers_tab()
        self._build_botmgmt_tab()
        self._build_tech_tab()
        self._build_cve_tab()
        self._build_email_tab()
        self._build_ports_tab()
        self._build_tls_tab()
        self._build_pages_tab()
        self._build_log_tab()

    def _build_summary_tab(self):
        f = self.tab_summary
        self.score_label = ttk.Label(f, text="—", font=("Segoe UI", 42, "bold"))
        self.score_label.pack(pady=(30, 4))
        self.score_sub = ttk.Label(f, text="Tarama henüz çalıştırılmadı", font=("Segoe UI", 11))
        self.score_sub.pack()
        self.summary_detail = tk.Text(f, height=14, wrap="word", state="disabled", font=("Consolas", 10))
        self.summary_detail.pack(fill="both", expand=True, padx=30, pady=20)

    def _build_headers_tab(self):
        f = self.tab_headers
        cols = ("label", "durum", "aciklama")
        self.header_tree = ttk.Treeview(f, columns=cols, show="headings", height=12)
        headers = {"label": "Güvenlik Başlığı", "durum": "Durum", "aciklama": "Ne İşe Yarar?"}
        widths = {"label": 200, "durum": 110, "aciklama": 560}
        for c in cols:
            self.header_tree.heading(c, text=headers[c])
            self.header_tree.column(c, width=widths[c], anchor="w")
        self.header_tree.tag_configure("ok", foreground="#15803d")
        self.header_tree.tag_configure("missing", foreground="#b91c1c")
        self.header_tree.pack(fill="both", expand=True, padx=10, pady=10)

    def _build_botmgmt_tab(self):
        f = self.tab_botmgmt
        ttk.Label(f, text="Tespit Edilen Bot Yönetimi / CDN Platformları", font=("Segoe UI", 11, "bold")).pack(anchor="w", padx=10, pady=(10, 4))
        cols = ("provider", "evidence")
        self.bot_tree = ttk.Treeview(f, columns=cols, show="headings", height=8)
        self.bot_tree.heading("provider", text="Platform")
        self.bot_tree.heading("evidence", text="Tespit Kanıtı")
        self.bot_tree.column("provider", width=260, anchor="w")
        self.bot_tree.column("evidence", width=560, anchor="w")
        self.bot_tree.pack(fill="both", expand=False, padx=10, pady=4)
        self.bot_note = ttk.Label(f, text="", wraplength=850, justify="left", foreground="#5b6b82")
        self.bot_note.pack(anchor="w", padx=10, pady=10)

    def _build_tech_tab(self):
        f = self.tab_tech
        ttk.Label(f, text="Sunucu / CMS / Framework Parmak İzi (OWASP OAT-018 — Footprinting)",
                  font=("Segoe UI", 11, "bold")).pack(anchor="w", padx=10, pady=(10, 4))
        cols = ("category", "name", "evidence")
        self.tech_tree = ttk.Treeview(f, columns=cols, show="headings", height=10)
        self.tech_tree.heading("category", text="Kategori")
        self.tech_tree.heading("name", text="Tespit")
        self.tech_tree.heading("evidence", text="Kanıt")
        self.tech_tree.column("category", width=170, anchor="w")
        self.tech_tree.column("name", width=200, anchor="w")
        self.tech_tree.column("evidence", width=430, anchor="w")
        self.tech_tree.pack(fill="both", expand=True, padx=10, pady=6)

    def _build_cve_tab(self):
        f = self.tab_cve
        ttk.Label(f, text="Olası İlişkili CVE Kayıtları (NVD)", font=("Segoe UI", 11, "bold")).pack(anchor="w", padx=10, pady=(10, 4))

        cols = ("technology", "cve_id", "severity", "score", "description")
        self.cve_tree = ttk.Treeview(f, columns=cols, show="headings", height=12)
        headers = {"technology": "Teknoloji", "cve_id": "CVE ID", "severity": "Şiddet",
                   "score": "Skor", "description": "Açıklama (İngilizce, NVD kaynaklı)"}
        widths = {"technology": 150, "cve_id": 130, "severity": 90, "score": 60, "description": 480}
        for c in cols:
            self.cve_tree.heading(c, text=headers[c])
            self.cve_tree.column(c, width=widths[c], anchor="w")
        self.cve_tree.tag_configure("critical", foreground="#b91c1c")
        self.cve_tree.tag_configure("high", foreground="#c2410c")
        self.cve_tree.tag_configure("medium", foreground="#b45309")
        self.cve_tree.tag_configure("low", foreground="#5b6b82")
        self.cve_tree.pack(fill="both", expand=True, padx=10, pady=6)

    def _build_email_tab(self):
        f = self.tab_email
        ttk.Label(f, text="E-posta Sahteciliği Koruması (SPF / DMARC)", font=("Segoe UI", 11, "bold")).pack(anchor="w", padx=10, pady=(10, 6))
        self.email_text = tk.Text(f, height=14, wrap="word", state="disabled", font=("Consolas", 10))
        self.email_text.pack(fill="both", expand=True, padx=20, pady=10)

    def _build_ports_tab(self):
        f = self.tab_ports
        ttk.Label(f, text="Yaygın Portlarda Pasif Bağlantı Testi", font=("Segoe UI", 11, "bold")).pack(anchor="w", padx=10, pady=(10, 4))
        cols = ("port", "service", "status")
        self.ports_tree = ttk.Treeview(f, columns=cols, show="headings", height=10)
        self.ports_tree.heading("port", text="Port")
        self.ports_tree.heading("service", text="Bilinen Servis")
        self.ports_tree.heading("status", text="Durum")
        self.ports_tree.column("port", width=90, anchor="center")
        self.ports_tree.column("service", width=200, anchor="w")
        self.ports_tree.column("status", width=200, anchor="w")
        self.ports_tree.tag_configure("open", foreground="#b45309")
        self.ports_tree.tag_configure("closed", foreground="#5b6b82")
        self.ports_tree.pack(fill="both", expand=True, padx=10, pady=6)

    def _build_tls_tab(self):
        f = self.tab_tls
        self.tls_text = tk.Text(f, height=12, wrap="word", state="disabled", font=("Consolas", 11))
        self.tls_text.pack(fill="both", expand=True, padx=20, pady=20)

    def _build_pages_tab(self):
        f = self.tab_pages
        cols = ("url", "status", "title")
        self.pages_tree = ttk.Treeview(f, columns=cols, show="headings", height=14)
        self.pages_tree.heading("url", text="URL")
        self.pages_tree.heading("status", text="HTTP")
        self.pages_tree.heading("title", text="Sayfa Başlığı")
        self.pages_tree.column("url", width=380, anchor="w")
        self.pages_tree.column("status", width=70, anchor="center")
        self.pages_tree.column("title", width=420, anchor="w")
        self.pages_tree.pack(fill="both", expand=True, padx=10, pady=10)

    def _build_log_tab(self):
        f = self.tab_log
        self.log_text = tk.Text(f, wrap="word", state="disabled", font=("Consolas", 10))
        self.log_text.tag_configure("warn", foreground="#b45309")
        self.log_text.tag_configure("danger", foreground="#b91c1c")
        self.log_text.pack(fill="both", expand=True, padx=10, pady=10)

    # ---------- actions ----------
    def start_scan(self):
        target = self.url_entry.get().strip()
        if not target:
            messagebox.showerror("Hata", "Lütfen bir domain veya URL girin.")
            return
        for tree in (self.header_tree, self.bot_tree, self.pages_tree, self.tech_tree, self.ports_tree, self.cve_tree):
            tree.delete(*tree.get_children())
        self._set_text(self.summary_detail, "")
        self._set_text(self.tls_text, "")
        self._set_text(self.log_text, "")
        self._set_text(self.email_text, "")
        self.score_label.config(text="—")
        self.score_sub.config(text="Taranıyor…")
        self.bot_note.config(text="")

        self.stop_event.clear()
        self.start_btn.config(state="disabled")
        self.stop_btn.config(state="normal")
        self.export_btn.config(state="disabled")
        self.export_pdf_btn.config(state="disabled")

        engine = ScanEngine(
            target, self.max_pages_var.get(), self.delay_var.get(),
            self.robots_var.get(), self.log_queue, self.stop_event,
        )
        threading.Thread(target=engine.run, daemon=True).start()

    def stop_scan(self):
        self.stop_event.set()
        self.stop_btn.config(state="disabled")

    def _set_text(self, widget, text):
        widget.config(state="normal")
        widget.delete("1.0", "end")
        widget.insert("1.0", text)
        widget.config(state="disabled")

    def _append_log(self, msg, level):
        self.log_text.config(state="normal")
        self.log_text.insert("end", f"[{log_ts()}] {msg}\n", level if level != "info" else "")
        self.log_text.see("end")
        self.log_text.config(state="disabled")

    def _poll_queue(self):
        try:
            while True:
                item = self.log_queue.get_nowait()
                kind = item[0]
                if kind == "log":
                    self._append_log(item[1], item[2])
                elif kind == "page":
                    p = item[1]
                    self.pages_tree.insert("", "end", values=(p["url"], p["status"], p["title"]))
                elif kind == "done":
                    self._render_report(item[1])
                    self.start_btn.config(state="normal")
                    self.stop_btn.config(state="disabled")
                    self.export_btn.config(state="normal")
                    self.export_pdf_btn.config(state="normal")
        except queue.Empty:
            pass
        self.after(150, self._poll_queue)

    def _render_report(self, data):
        self.last_report = data

        score = data["header_score"]
        self.score_label.config(text=f"{score}/100")
        if score >= 80:
            verdict, color = "İYİ — Temel güvenlik başlıkları büyük ölçüde mevcut", "#15803d"
        elif score >= 50:
            verdict, color = "ORTA — Bazı önemli güvenlik başlıkları eksik", "#b45309"
        else:
            verdict, color = "ZAYIF — Kritik güvenlik başlıkları eksik", "#b91c1c"
        self.score_label.config(foreground=color)
        self.score_sub.config(text=f"{data['domain']} — {verdict}")

        missing = [h["label"] for h in data["header_results"] if not h["present"]]
        summary_lines = [
            f"Hedef: {data['domain']}",
            f"Taranan sayfa sayısı: {data['page_count']}",
            f"Güvenlik Başlığı Skoru: {score}/100",
            "",
            "Eksik başlıklar: " + (", ".join(missing) if missing else "Yok — tebrikler!"),
            "",
            "robots.txt disallow örnekleri: " + (", ".join(data["disallowed_sample"]) if data["disallowed_sample"] else "Bulunamadı / tümüne izin veriliyor"),
            "",
            "Bot yönetimi: " + (", ".join(b["provider"] for b in data["bot_mgmt"]) if data["bot_mgmt"] else "Tespit edilmedi (bu, sitenin daha basit anti-bot önlemleri kullandığı anlamına gelebilir)"),
        ]
        self._set_text(self.summary_detail, "\n".join(summary_lines))

        for h in data["header_results"]:
            durum = "✓ Mevcut" if h["present"] else f"✗ Eksik (-{h['penalty']} puan)"
            tag = "ok" if h["present"] else "missing"
            self.header_tree.insert("", "end", values=(h["label"], durum, h["desc"]), tags=(tag,))

        if data["bot_mgmt"]:
            for b in data["bot_mgmt"]:
                self.bot_tree.insert("", "end", values=(b["provider"], b["evidence"]))
            self.bot_note.config(text=(
                "Bu platform(lar), sunumdaki 'çok katmanlı anti-bot savunma' mimarisinin kurumsal bir "
                "uygulamasıdır — ağ/kimlik, parmak izi, davranışsal analiz ve meydan okuma sinyallerini birleştirir."
            ))
        else:
            self.bot_tree.insert("", "end", values=("Tespit edilmedi", "Bilinen bir CDN/bot-yönetimi imzası bulunamadı"))
            self.bot_note.config(text=(
                "Bilinen bir imza bulunamamış olması, sitenin hiç korumasının olmadığı anlamına gelmez — "
                "farklı/özel bir çözüm kullanıyor veya bu yüzeysel kontrolün tespit edemediği bir katman olabilir."
            ))

        tls = data["tls_info"]
        if tls.get("valid"):
            warn_line = "" if tls["days_left"] > 30 else "\n⚠ UYARI: Sertifikanın süresi 30 günden az kaldı!"
            tls_lines = [
                f"Sertifika Durumu: GEÇERLİ",
                f"Veren Kurum (Issuer): {tls['issuer']}",
                f"Son Geçerlilik Tarihi: {tls['not_after']}",
                f"Kalan Gün: {tls['days_left']}",
                warn_line,
            ]
        else:
            tls_lines = [f"Sertifika kontrolü başarısız: {tls.get('error', 'bilinmeyen hata')}"]
        self._set_text(self.tls_text, "\n".join(tls_lines))

        # ---- Teknoloji tespiti ----
        tech_results = data.get("tech_results", [])
        if tech_results:
            for t in tech_results:
                name_display = f"{t['name']} ({t['version']})" if t.get("version") else t["name"]
                self.tech_tree.insert("", "end", values=(t["category"], name_display, t["evidence"]))
        else:
            self.tech_tree.insert("", "end", values=("—", "Bilinen bir imza tespit edilmedi", "Özel/kapalı kaynaklı bir yapı olabilir"))

        # ---- CVE eşleştirmesi ----
        cve_results = data.get("cve_results", [])
        if not cve_results:
            self.cve_tree.insert("", "end", values=("—", "—", "—", "—", "CVE sorgusu yapılacak spesifik bir teknoloji/sürüm tespit edilemedi"))
        else:
            for cr in cve_results:
                tech_label = cr.get("technology", "?")
                if cr.get("error"):
                    self.cve_tree.insert("", "end", values=(tech_label, "—", "—", "—", cr["error"]))
                elif not cr.get("results"):
                    self.cve_tree.insert("", "end", values=(tech_label, "—", "—", "—", "Bilinen bir CVE kaydı bulunamadı"))
                else:
                    for r in cr["results"]:
                        sev = str(r.get("severity", "-")).upper()
                        tag = {"CRITICAL": "critical", "HIGH": "high", "MEDIUM": "medium", "LOW": "low"}.get(sev, "")
                        self.cve_tree.insert("", "end", values=(
                            tech_label, r["cve_id"], r.get("severity", "-"), r.get("score", "-"), r.get("description", "")
                        ), tags=(tag,) if tag else ())

        # ---- E-posta güvenliği (SPF/DMARC) ----
        email_sec = data.get("email_security", {})
        if not email_sec.get("available", True):
            email_lines = ["dnspython kütüphanesi kurulu değil.", "Bu kontrolü etkinleştirmek için:", "    pip install dnspython", "", "(Diğer tüm sekmeler normal şekilde çalışır.)"]
        else:
            spf = email_sec.get("spf", {})
            dmarc = email_sec.get("dmarc", {})
            email_lines = [
                "SPF (Sender Policy Framework):",
                ("  ✓ Mevcut → " + spf["record"]) if spf.get("present") else "  ✗ Bulunamadı — bu alan adı adına e-posta göndermek isteyen sahte kaynaklar daha kolay tespit edilemeyebilir.",
                "",
                "DMARC (Domain-based Message Authentication):",
                ("  ✓ Mevcut → " + dmarc["record"]) if dmarc.get("present") else "  ✗ Bulunamadı — SPF/DKIM doğrulaması başarısız olan e-postalar için politika tanımlanmamış.",
                "",
                "Neden önemli? SPF ve DMARC eksikliği, kurumunuz adına phishing/sahte e-posta gönderilmesini",
                "kolaylaştırabilir — bu, sunumdaki 'kimlik hasadı' ve sosyal mühendislik risklerini besleyen",
                "tamamlayıcı bir açıktır.",
            ]
        self._set_text(self.email_text, "\n".join(email_lines))

        # ---- Port taraması ----
        for p in data.get("port_results", []):
            durum = "AÇIK" if p["open"] else "Kapalı / erişilemiyor"
            tag = "open" if p["open"] else "closed"
            self.ports_tree.insert("", "end", values=(p["port"], p["service"], durum), tags=(tag,))

    def export_report(self):
        if not self.last_report:
            return
        path = filedialog.asksaveasfilename(defaultextension=".json", filetypes=[("JSON dosyası", "*.json")])
        if not path:
            return
        try:
            with open(path, "w", encoding="utf-8") as f:
                json.dump(self.last_report, f, ensure_ascii=False, indent=2)
            messagebox.showinfo("Başarılı", f"Rapor kaydedildi:\n{path}")
        except OSError as e:
            messagebox.showerror("Hata", f"Kaydedilemedi:\n{e}")

    def export_pdf(self):
        if not self.last_report:
            return
        if not HAVE_FPDF:
            messagebox.showerror(
                "Eksik kütüphane",
                "PDF raporu oluşturmak için önce şunu kurup uygulamayı yeniden başlatın:\n\npip install fpdf2",
            )
            return
        path = filedialog.asksaveasfilename(defaultextension=".pdf", filetypes=[("PDF dosyası", "*.pdf")])
        if not path:
            return
        try:
            build_pdf_report(self.last_report, path)
            messagebox.showinfo("Başarılı", f"PDF rapor kaydedildi:\n{path}")
        except Exception as e:
            messagebox.showerror("Hata", f"PDF oluşturulamadı:\n{e}")


# ---------------------------------------------------------------------
# PDF report generation
# ---------------------------------------------------------------------
TURKISH_ASCII_MAP = str.maketrans({
    "ş": "s", "Ş": "S", "ğ": "g", "Ğ": "G", "ı": "i", "İ": "I",
    "ö": "o", "Ö": "O", "ü": "u", "Ü": "U", "ç": "c", "Ç": "C",
    "—": "-", "’": "'", "‘": "'", "“": '"', "”": '"',
})


def _find_unicode_font():
    candidates = [
        r"C:\Windows\Fonts\segoeui.ttf",
        r"C:\Windows\Fonts\calibri.ttf",
        r"C:\Windows\Fonts\arial.ttf",
        "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
    ]
    for c in candidates:
        if os.path.exists(c):
            return c
    return None


def build_pdf_report(data, out_path):
    pdf = FPDF()
    pdf.add_page()
    pdf.set_auto_page_break(auto=True, margin=15)

    font_path = _find_unicode_font()
    unicode_ok = False
    if font_path:
        try:
            try:
                pdf.add_font("UniFont", "", font_path)
                pdf.add_font("UniFont", "B", font_path)
            except TypeError:
                pdf.add_font("UniFont", "", font_path, uni=True)
                pdf.add_font("UniFont", "B", font_path, uni=True)
            pdf.set_font("UniFont", size=12)
            unicode_ok = True
        except Exception:
            unicode_ok = False
    if not unicode_ok:
        pdf.set_font("Helvetica", size=12)

    def T(text):
        """Unicode font yoksa Turkce karakterleri ASCII'ye cevirir."""
        return text if unicode_ok else str(text).translate(TURKISH_ASCII_MAP)

    def h1(text):
        pdf.set_font(pdf.font_family, size=17, style="B")
        pdf.set_text_color(11, 31, 58)
        pdf.cell(0, 10, T(text), ln=True)
        pdf.set_text_color(0, 0, 0)

    def h2(text):
        pdf.ln(3)
        pdf.set_font(pdf.font_family, size=13, style="B")
        pdf.set_text_color(31, 74, 107)
        pdf.cell(0, 8, T(text), ln=True)
        pdf.set_text_color(0, 0, 0)
        pdf.set_font(pdf.font_family, size=11)

    def p(text):
        pdf.set_font(pdf.font_family, size=10.5)
        pdf.set_x(pdf.l_margin)
        pdf.multi_cell(0, 6, T(text))

    def spacer(h=3):
        pdf.ln(h)

    # ---- Header ----
    pdf.set_fill_color(11, 31, 58)
    pdf.rect(0, 0, 210, 22, style="F")
    pdf.set_xy(10, 6)
    pdf.set_text_color(255, 255, 255)
    pdf.set_font(pdf.font_family, size=16, style="B")
    pdf.cell(0, 10, T("Web Guvenlik Maruziyet Raporu"), ln=True)
    pdf.set_text_color(0, 0, 0)
    pdf.set_xy(10, 26)

    pdf.set_font(pdf.font_family, size=10)
    pdf.cell(0, 6, T(f"Hedef: {data.get('domain','-')}"), ln=True)
    pdf.cell(0, 6, T(f"Rapor Tarihi: {datetime.now().strftime('%d.%m.%Y %H:%M')}"), ln=True)
    pdf.cell(0, 6, T(f"Taranan Sayfa Sayisi: {data.get('page_count', 0)}"), ln=True)
    spacer(4)

    # ---- Score ----
    score = data.get("header_score", 0)
    if score >= 80:
        sc_color = (21, 128, 61)
    elif score >= 50:
        sc_color = (180, 83, 9)
    else:
        sc_color = (185, 28, 28)
    pdf.set_font(pdf.font_family, size=26, style="B")
    pdf.set_text_color(*sc_color)
    pdf.cell(0, 14, T(f"Guvenlik Basligi Skoru: {score}/100"), ln=True)
    pdf.set_text_color(0, 0, 0)
    spacer(2)

    # ---- Security headers ----
    h1("Guvenlik Basliklari")
    for hdr in data.get("header_results", []):
        durum = "MEVCUT" if hdr["present"] else f"EKSIK (-{hdr['penalty']} puan)"
        p(f"- {hdr['label']}: {durum}")
        p(f"   {hdr['desc']}")
    spacer(2)

    # ---- Bot management ----
    h1("Bot Yonetimi / CDN Tespiti")
    bot_mgmt = data.get("bot_mgmt", [])
    if bot_mgmt:
        for b in bot_mgmt:
            p(f"- {b['provider']} ({b['evidence']})")
    else:
        p("Bilinen bir CDN/bot-yonetimi imzasi bulunamadi.")
    spacer(2)

    # ---- Technology fingerprint ----
    h1("Teknoloji / CMS Parmak Izi (OWASP OAT-018)")
    tech_results = data.get("tech_results", [])
    if tech_results:
        for t in tech_results:
            version_str = f" (surum: {t['version']})" if t.get("version") else ""
            p(f"- [{t['category']}] {t['name']}{version_str} - {t['evidence']}")
    else:
        p("Bilinen bir teknoloji imzasi tespit edilmedi.")
    spacer(2)

    # ---- CVE matching (OWASP OAT-014) ----
    h1("Olasi Iliskili CVE Kayitlari - NVD (OWASP OAT-014)")
    p("UYARI: Bu bir kanit degildir. Tespit edilen teknoloji adi ve varsa surumu ile NVD'de yapilan "
      "bir anahtar kelime aramasidir - sitenin bu CVE'lere karsi gercekten savunmasiz oldugunu "
      "GOSTERMEZ. Kesin dogrulama icin surum bilgisinin manuel teyidi gerekir.")
    cve_results = data.get("cve_results", [])
    if not cve_results:
        p("CVE sorgusu yapilacak spesifik bir teknoloji/surum tespit edilemedi.")
    else:
        for cr in cve_results:
            tech_label = cr.get("technology", "?")
            if cr.get("error"):
                p(f"- {tech_label}: {cr['error']}")
            elif not cr.get("results"):
                p(f"- {tech_label}: bilinen bir CVE kaydi bulunamadi.")
            else:
                p(f"- {tech_label}:")
                for r in cr["results"]:
                    p(f"    {r['cve_id']} (siddet: {r.get('severity','-')}, skor: {r.get('score','-')}) - {r.get('description','')}")
    spacer(2)

    # ---- Email security ----
    h1("E-posta Guvenligi (SPF / DMARC)")
    email_sec = data.get("email_security", {})
    if not email_sec.get("available", True):
        p("dnspython kurulu olmadigi icin bu kontrol calistirilamadi.")
    else:
        spf = email_sec.get("spf", {})
        dmarc = email_sec.get("dmarc", {})
        p("SPF: " + ("MEVCUT - " + spf["record"] if spf.get("present") else "BULUNAMADI"))
        p("DMARC: " + ("MEVCUT - " + dmarc["record"] if dmarc.get("present") else "BULUNAMADI"))
    spacer(2)

    # ---- Ports ----
    h1("Port Taramasi (Pasif Baglanti Testi)")
    for pr in data.get("port_results", []):
        durum = "ACIK" if pr["open"] else "Kapali / erisilemiyor"
        p(f"- Port {pr['port']} ({pr['service']}): {durum}")
    spacer(2)

    # ---- TLS ----
    h1("TLS Sertifikasi")
    tls = data.get("tls_info", {})
    if tls.get("valid"):
        p(f"Durum: GECERLI")
        p(f"Veren Kurum: {tls.get('issuer','-')}")
        p(f"Son Gecerlilik Tarihi: {tls.get('not_after','-')}")
        p(f"Kalan Gun: {tls.get('days_left','-')}")
    else:
        p(f"Sertifika kontrolu basarisiz: {tls.get('error','bilinmeyen hata')}")
    spacer(4)

    pdf.output(out_path)


if __name__ == "__main__":
    app = ScannerApp()
    app.mainloop()