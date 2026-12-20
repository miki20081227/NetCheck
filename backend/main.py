from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse, FileResponse
import socket
import ipaddress
import asyncio
import time
import os
import ssl
import re
from collections import defaultdict
import httpx
import requests
from datetime import datetime

app = FastAPI(title="NetCheck API")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

FRONTEND_DIR = os.path.join(os.path.dirname(__file__), "..", "frontend")

@app.get("/", response_class=HTMLResponse)
async def root():
    return FileResponse(os.path.join(FRONTEND_DIR, "index.html"))

# ===== Лимиты =====
scan_history = defaultdict(list)
check_history = defaultdict(list)
ai_history = defaultdict(list)
dns_history = defaultdict(list)
RATE_LIMIT_SCAN = 10
RATE_LIMIT_CHECK = 20
RATE_LIMIT_AI = 5
RATE_LIMIT_DNS = 30
WINDOW = 3600

# ===== SSRF-защита =====
def is_safe_target(host: str):
    try:
        infos = socket.getaddrinfo(host, None, socket.AF_INET)
    except Exception:
        return False, f"Не удалось разрешить адрес: {host}"
    for info in infos:
        ip_str = info[4][0]
        try:
            addr = ipaddress.ip_address(ip_str)
        except ValueError:
            return False, f"Некорректный IP: {ip_str}"
        if (addr.is_private or addr.is_loopback or addr.is_link_local
                or addr.is_reserved or addr.is_multicast or addr.is_unspecified):
            return False, (f"Адрес {ip_str} относится к приватной/локальной сети. "
                           f"Сканирование внутренних адресов запрещено.")
    return True, ""

# ===== Сканер портов с banner grab =====
PORTS_TO_SCAN = [
    (21, "FTP"), (22, "SSH"), (23, "Telnet"), (25, "SMTP"),
    (53, "DNS"), (79, "Finger"), (80, "HTTP"), (110, "POP3"),
    (113, "Ident"), (135, "RPC"), (137, "NetBIOS-NS"), (138, "NetBIOS-DGM"),
    (139, "NetBIOS-SSN"), (143, "IMAP"), (194, "IRC"), (443, "HTTPS"),
    (445, "SMB"), (500, "ISAKMP"), (1080, "SOCKS-PROXY"),
    (1243, "SubSeven"), (1433, "MSSQL"), (3306, "MySQL"),
    (3389, "RDP"), (5000, "Bobax"), (5432, "PostgreSQL"),
    (6379, "Redis"), (8080, "HTTP-Proxy"), (8443, "HTTPS-Alt"),
    (12345, "NetBus"), (12348, "BioNet"), (21544, "Girlfriend"),
    (27017, "MongoDB"), (27374, "SubSeven"), (30003, "Lam3rZ"),
    (31337, "Back Orifice"),
]

def _scan(ip: str):
    results = []
    for port, name in PORTS_TO_SCAN:
        status = "closed"
        banner = ""
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(2)
            code = sock.connect_ex((ip, port))
            if code == 0:
                try:
                    sock.settimeout(1.5)
                    data = sock.recv(128)
                    if data:
                        banner = data.decode('utf-8', errors='ignore').strip()[:80]
                        status = "open"
                    else:
                        status = "filtered"
                except socket.timeout:
                    status = "filtered"
                except Exception:
                    status = "filtered"
            sock.close()
        except Exception:
            status = "error"
        results.append({"port": port, "name": name, "status": status, "banner": banner})
    return results

@app.get("/api/scan-ports")
async def scan_ports(request: Request, target_ip: str = None):
    client_ip = request.client.host
    now = time.time()
    scan_history[client_ip] = [t for t in scan_history[client_ip] if now - t < WINDOW]
    if len(scan_history[client_ip]) >= RATE_LIMIT_SCAN:
        return {"error": f"Лимит сканирования исчерпан ({RATE_LIMIT_SCAN}/час)."}
    scan_history[client_ip].append(now)

    if target_ip and target_ip.strip():
        ok, reason = await asyncio.to_thread(is_safe_target, target_ip.strip())
        if not ok:
            return {"error": reason}
        ip = target_ip.strip()
    else:
        ip = client_ip

    results = await asyncio.to_thread(_scan, ip)
    open_count = sum(1 for r in results if r["status"] == "open")
    filtered_count = sum(1 for r in results if r["status"] == "filtered")
    return {"ip": ip, "ports": results, "total": len(results), "open": open_count, "filtered": filtered_count}

# ===== HTTP-ответ =====
@app.get("/api/check-response")
async def check_response(request: Request, url: str, follow_redirects: bool = True):
    client_ip = request.client.host
    now = time.time()
    check_history[client_ip] = [t for t in check_history[client_ip] if now - t < WINDOW]
    if len(check_history[client_ip]) >= RATE_LIMIT_CHECK:
        return {"error": f"Лимит проверок исчерпан ({RATE_LIMIT_CHECK}/час)."}
    check_history[client_ip].append(now)

    if not url.startswith(("http://", "https://")):
        url = "https://" + url

    from urllib.parse import urlparse
    parsed = urlparse(url)
    host = parsed.hostname
    if not host:
        return {"error": "Некорректный URL"}

    ok, reason = await asyncio.to_thread(is_safe_target, host)
    if not ok:
        return {"error": reason}

    try:
        async with httpx.AsyncClient(timeout=10, follow_redirects=follow_redirects) as client:
            start = time.time()
            response = await client.get(url, headers={"User-Agent": "NetCheck/1.0"})
            elapsed = time.time() - start

            headers = [{"name": k, "value": v} for k, v in response.headers.items()]
            redirects = []
            if response.history:
                for resp in response.history:
                    redirects.append({
                        "status": resp.status_code,
                        "url": str(resp.url),
                        "location": resp.headers.get("location", "")
                    })

            return {
                "url": str(response.url),
                "status_code": response.status_code,
                "status_text": response.reason_phrase,
                "headers": headers,
                "response_time": f"{elapsed*1000:.0f} ms",
                "redirects": redirects,
                "final_url": str(response.url) if response.history else None,
                "http_version": str(response.http_version) if hasattr(response, "http_version") else "unknown"
            }
    except httpx.TimeoutException:
        return {"error": "Таймаут (10 сек)"}
    except httpx.ConnectError as e:
        return {"error": f"Ошибка подключения: {str(e)}"}
    except Exception as e:
        return {"error": str(e)}

# ===== SSL-сертификат =====
def _get_ssl_info(host: str):
    ctx = ssl.create_default_context()
    try:
        with ctx.wrap_socket(socket.socket(), server_hostname=host) as s:
            s.settimeout(5)
            s.connect((host, 443))
            cert = s.getpeercert()
            return cert
    except ssl.SSLCertVerificationError as e:
        return {"error": f"SSL-ошибка: {str(e)}"}
    except Exception as e:
        return {"error": str(e)}

# ===== Blacklist (DNSBL) =====
DNSBL_LIST = [
    ("zen.spamhaus.org", "Spamhaus ZEN"),
    ("bl.spamcop.net", "SpamCop"),
    ("dnsbl.sorbs.net", "SORBS"),
    ("b.barracudacentral.org", "Barracuda"),
    ("dnsbl-1.uceprotect.net", "UCEPROTECT-1"),
]

def _reverse_ip(ip: str):
    parts = ip.split(".")
    return ".".join(reversed(parts))

def _check_dnsbl(ip: str):
    """Проверка IP в DNSBL через DNS-over-HTTPS (обход блокировки UDP/53)."""
    reversed_ip = _reverse_ip(ip)
    results = []
    
    # Используем DNS-over-HTTPS через Google (порт 443, не блокируется)
    doh_url = "https://dns.google/resolve"
    
    for zone, name in DNSBL_LIST:
        query = f"{reversed_ip}.{zone}"
        try:
            import requests as req
            resp = req.get(doh_url, params={"name": query, "type": "A"}, timeout=5)
            data = resp.json()
            # Если есть Answer — IP в блеклисте
            listed = bool(data.get("Answer"))
        except Exception:
            listed = False
        results.append({"zone": zone, "name": name, "listed": listed})
    
    return results

# ===== CMS-детектор =====
CMS_PATTERNS = [
    ("WordPress", ["wp-content", "wp-includes", "/wp-json/", "wp-login.php"]),
    ("1C-Bitrix", ["/bitrix/", "bitrix_sessid", "BX"]),
    ("Joomla", ["/components/com_", "/media/jui/", "joomla"]),
    ("OpenCart", ["/catalog/view/", "opencart", "route=product"]),
    ("MODX", ["/assets/components/", "modx"]),
    ("Tilda", ["tilda-cdn", "tilda.ru"]),
    ("Wix", ["wix.com", "wixstatic"]),
    ("Shopify", ["cdn.shopify.com", "myshopify"]),
    ("Drupal", ["/sites/default/files", "drupal"]),
    ("Magento", ["/static/frontend/", "magento"]),
]

def _detect_cms(html: str):
    html_lower = html.lower()
    found = []
    for name, patterns in CMS_PATTERNS:
        matches = sum(1 for p in patterns if p.lower() in html_lower)
        if matches > 0:
            found.append({"cms": name, "matches": matches, "confidence": "high" if matches >= 2 else "medium"})
    found.sort(key=lambda x: x["matches"], reverse=True)
    return found

def _detect_tech(headers: list):
    techs = []
    hdr_dict = {h["name"].lower(): h["value"] for h in headers}
    server = hdr_dict.get("server", "")
    if server:
        techs.append({"category": "Web-сервер", "name": server, "source": "Server"})
    xpb = hdr_dict.get("x-powered-by", "")
    if xpb:
        techs.append({"category": "Язык/Фреймворк", "name": xpb, "source": "X-Powered-By"})
    xgen = hdr_dict.get("x-generator", "")
    if xgen:
        techs.append({"category": "CMS", "name": xgen, "source": "X-Generator"})
    if "cf-ray" in hdr_dict or "cloudflare" in server.lower():
        techs.append({"category": "CDN/Защита", "name": "Cloudflare", "source": "CF-Ray"})
    if "x-ddsg" in hdr_dict or "ddos-guard" in server.lower():
        techs.append({"category": "CDN/Защита", "name": "DDoS-Guard", "source": "DDoS-Guard"})
    if "x-sucuri" in hdr_dict or "sucuri" in server.lower():
        techs.append({"category": "CDN/Защита", "name": "Sucuri", "source": "Sucuri"})
    if "via" in hdr_dict and "varnish" in hdr_dict["via"].lower():
        techs.append({"category": "Кэш", "name": "Varnish", "source": "Via"})
    if "x-cache" in hdr_dict:
        techs.append({"category": "Кэш", "name": hdr_dict["x-cache"], "source": "X-Cache"})
    return techs

@app.get("/api/security-audit")
async def security_audit(request: Request, url: str):
    client_ip = request.client.host
    now = time.time()
    dns_history[client_ip] = [t for t in dns_history[client_ip] if now - t < WINDOW]
    if len(dns_history[client_ip]) >= RATE_LIMIT_DNS:
        return {"error": f"Лимит исчерпан ({RATE_LIMIT_DNS}/час)."}
    dns_history[client_ip].append(now)

    if not url.startswith(("http://", "https://")):
        url = "https://" + url
    from urllib.parse import urlparse
    parsed = urlparse(url)
    host = parsed.hostname
    if not host:
        return {"error": "Некорректный URL"}

    ok, reason = await asyncio.to_thread(is_safe_target, host)
    if not ok:
        return {"error": reason}

    result = {"host": host}

    try:
        cert = await asyncio.to_thread(_get_ssl_info, host)
        if "error" not in cert:
            def parse_name(name):
                parts = []
                for rdn in name:
                    for attr_type, attr_value in rdn:
                        parts.append(f"{attr_type}={attr_value}")
                return ", ".join(parts)
            san = cert.get("subjectAltName", [])
            result["ssl"] = {
                "ok": True,
                "subject": parse_name(cert.get("subject", [])),
                "issuer": parse_name(cert.get("issuer", [])),
                "not_before": cert.get("notBefore", ""),
                "not_after": cert.get("notAfter", ""),
                "sans_count": len([v for t, v in san if t == "DNS"])
            }
        else:
            result["ssl"] = {"ok": False, "error": cert["error"]}
    except Exception as e:
        result["ssl"] = {"ok": False, "error": str(e)}

    try:
        async with httpx.AsyncClient(timeout=10, follow_redirects=True) as client:
            resp = await client.get(url, headers={"User-Agent": "NetCheck/1.0"})
            headers = [{"name": k, "value": v} for k, v in resp.headers.items()]
            html = resp.text[:50000]
            result["tech_stack"] = _detect_tech(headers)
            result["cms"] = _detect_cms(html)
            result["http_status"] = resp.status_code
            hdr_dict = {h["name"].lower(): h["value"] for h in headers}
            result["security_headers"] = {
                "hsts": "strict-transport-security" in hdr_dict,
                "csp": "content-security-policy" in hdr_dict,
                "xfo": "x-frame-options" in hdr_dict,
                "xcto": "x-content-type-options" in hdr_dict,
                "referrer_policy": "referrer-policy" in hdr_dict,
                "permissions_policy": "permissions-policy" in hdr_dict,
                "x_xss": "x-xss-protection" in hdr_dict
            }
    except Exception as e:
        result["http_error"] = str(e)

    try:
        ip_infos = socket.getaddrinfo(host, None, socket.AF_INET)
        if ip_infos:
            ip = ip_infos[0][4][0]
            result["blacklist"] = await asyncio.to_thread(_check_dnsbl, ip)
            result["blacklist_ip"] = ip
    except Exception:
        result["blacklist"] = []

    return result

# ===== DNS-записи =====
DNS_TYPES = ["A", "AAAA", "MX", "TXT", "NS", "CNAME", "SOA", "CAA"]

@app.get("/api/dns-records")
async def dns_records(request: Request, domain: str):
    client_ip = request.client.host
    now = time.time()
    dns_history[client_ip] = [t for t in dns_history[client_ip] if now - t < WINDOW]
    if len(dns_history[client_ip]) >= RATE_LIMIT_DNS:
        return {"error": f"Лимит исчерпан ({RATE_LIMIT_DNS}/час)."}
    dns_history[client_ip].append(now)

    domain = domain.strip().lower()
    if domain.startswith(("http://", "https://")):
        from urllib.parse import urlparse
        domain = urlparse(domain).hostname or domain

    results = {}
    async with httpx.AsyncClient(timeout=10) as client:
        for rtype in DNS_TYPES:
            try:
                resp = await client.get(
                    f"https://dns.google/resolve?name={domain}&type={rtype}"
                )
                data = resp.json()
                if data.get("Answer"):
                    results[rtype] = data["Answer"]
                elif data.get("Status") == 0:
                    results[rtype] = []
                else:
                    results[rtype] = {"error": data.get("Comment", "нет записей")}
            except Exception as e:
                results[rtype] = {"error": str(e)}

    return {"domain": domain, "records": results}

# ===== Whois (IP через 2ip.io, домены через RDAP) =====
IP2IO_KEY = "hk2wg0urczto5ro2"

@app.get("/api/whois")
async def whois_check(request: Request, target: str):
    client_ip = request.client.host
    now = time.time()
    dns_history[client_ip] = [t for t in dns_history[client_ip] if now - t < WINDOW]
    if len(dns_history[client_ip]) >= RATE_LIMIT_DNS:
        return {"error": f"Лимит исчерпан ({RATE_LIMIT_DNS}/час)."}
    dns_history[client_ip].append(now)

    target = target.strip()

    is_ip = False
    try:
        ipaddress.ip_address(target)
        is_ip = True
    except ValueError:
        pass

    if is_ip:
        if not IP2IO_KEY:
            return {"error": "API-ключ 2ip.io не настроен"}
        try:
            async with httpx.AsyncClient(timeout=15) as client:
                resp = await client.get(
                    f"https://api.2ip.io/whois/{target}?token={IP2IO_KEY}"
                )
                if resp.status_code != 200:
                    return {"error": f"2ip.io вернул {resp.status_code}"}
                return resp.json()
        except Exception as e:
            return {"error": str(e)}
    else:
        domain = target.lower()
        if domain.startswith(("http://", "https://")):
            from urllib.parse import urlparse
            domain = urlparse(domain).hostname or domain
        try:
            async with httpx.AsyncClient(timeout=15, follow_redirects=True) as client:
                resp = await client.get(f"https://rdap.org/domain/{domain}")
                if resp.status_code != 200:
                    return {"error": f"RDAP вернул {resp.status_code}. Возможно, домен не найден."}
                data = resp.json()
                result = {
                    "domain": domain,
                    "source": "RDAP",
                    "status": data.get("status", []),
                    "events": [],
                    "nameservers": [],
                    "registrar": None
                }
                for event in data.get("events", []):
                    result["events"].append({
                        "action": event.get("eventAction", ""),
                        "date": event.get("eventDate", "")
                    })
                for ns in data.get("nameservers", []):
                    result["nameservers"].append(ns.get("ldhName", ""))
                for entity in data.get("entities", []):
                    roles = entity.get("roles", [])
                    if "registrar" in roles:
                        vcard = entity.get("vcardArray", [])
                        if len(vcard) > 1:
                            for item in vcard[1]:
                                if item[0] == "fn":
                                    result["registrar"] = item[3]
                                    break
                return result
        except Exception as e:
            return {"error": f"RDAP ошибка: {str(e)}"}

# ===== AI-анализ =====
ZVENO_API_KEY = "sk-V7YizhcttHfyTOADm_6vCEArs8UUcAtO_zX3XSL9k-U"
ZVENO_BASE = "https://api.zveno.ai/v1"
ZVENO_MODEL = "deepseek/deepseek-v4.1-flash-1017"

SYSTEM_PROMPT = """Ты — эксперт по сетевой безопасности, DevOps и веб-инфраструктуре.
Отвечай на русском языке. Формат ответа — структурированный markdown с разделами:
- Краткий вердикт (1-2 предложения)
- Критические проблемы (если есть)
- Рекомендации по улучшению
- Что работает хорошо
- Пошаговый план действий

Будь конкретным: называй команды, конфиги, ссылки на документацию. Не лей воду."""

@app.post("/api/ai-analyze")
async def ai_analyze(request: Request, body: dict):
    client_ip = request.client.host
    now = time.time()
    ai_history[client_ip] = [t for t in ai_history[client_ip] if now - t < WINDOW]
    if len(ai_history[client_ip]) >= RATE_LIMIT_AI:
        return {"error": f"Лимит AI-анализа исчерпан ({RATE_LIMIT_AI}/час). Попробуйте позже."}
    ai_history[client_ip].append(now)

    sections = []
    ps = body.get("port_scan")
    if ps and ps.get("ports"):
        open_ports = [p for p in ps["ports"] if p["status"] == "open"]
        filtered_ports = [p for p in ps["ports"] if p["status"] == "filtered"]
        parts = [str(p["port"]) + " (" + p["name"] + ")" for p in open_ports]
        open_str = ", ".join(parts) if parts else "нет"
        filtered_str = ", ".join(str(p["port"]) for p in filtered_ports[:10]) if filtered_ports else "нет"
        sections.append(
            "### Сканер портов (" + str(ps.get("ip", "?")) + ")\n" +
            "Реально открыто: " + str(ps.get("open", 0)) + " из " + str(ps.get("total", 0)) + "\n" +
            "Отфильтровано (proxy): " + str(ps.get("filtered", 0)) + "\n" +
            "Открытые: " + open_str + "\n" +
            "Отфильтрованные (первые 10): " + filtered_str
        )

    hc = body.get("http_check")
    if hc and hc.get("status_code"):
        hdr_lines = ["- " + h["name"] + ": " + h["value"] for h in hc.get("headers", [])[:15]]
        sections.append(
            "### HTTP-ответ (" + str(hc.get("url", "?")) + ")\n" +
            "Статус: " + str(hc.get("status_code")) + " (" + str(hc.get("status_text", "")) + ")\n" +
            "Время ответа: " + str(hc.get("response_time", "?")) + "\n" +
            "Ключевые заголовки:\n" + "\n".join(hdr_lines)
        )

    sa = body.get("security_audit")
    if sa:
        sec_parts = []
        sh = sa.get("security_headers", {})
        for k, v in sh.items():
            sec_parts.append(f"- {k}: {'✅' if v else '❌'}")
        sections.append(
            "### Аудит безопасности (" + str(sa.get("host", "?")) + ")\n" +
            "SSL: " + ("✅ OK" if sa.get("ssl", {}).get("ok") else "❌ " + sa.get("ssl", {}).get("error", "нет")) + "\n" +
            "CMS: " + ", ".join(c["cms"] for c in sa.get("cms", [])) + "\n" +
            "Технологии: " + ", ".join(t["name"] for t in sa.get("tech_stack", [])) + "\n" +
            "Security-заголовки:\n" + "\n".join(sec_parts) + "\n" +
            "Blacklist: " + str(sa.get("blacklist_ip", "?")) + " — в списках: " + str(sum(1 for b in sa.get("blacklist", []) if b.get("listed")))
        )

    sp = body.get("seo_passport")
    if sp and sp.get("categories"):
        cat_lines = []
        for key, cat in sp["categories"].items():
            cat_lines.append(f"- {key}: {cat['score']}/{cat['max']} — {cat['message']}")
        sections.append(
            "### SEO-паспорт (" + str(sp.get("domain", "?")) + ")\n" +
            "Итоговый score: " + str(sp.get("score", 0)) + "/100\n" +
            "\n".join(cat_lines)
        )

    n = body.get("network")
    if n:
        sections.append(
            "### Сеть пользователя\n" +
            "Тип: " + str(n.get("type", "?")) + "\n" +
            "Качество: " + str(n.get("quality", "?")) + "\n" +
            "Скорость: " + str(n.get("speed", "?")) + "\n" +
            "Пинг: " + str(n.get("ping", "?"))
        )

    g = body.get("geo")
    if g and g.get("ip"):
        sections.append(
            "### Гео IP (" + str(g.get("ip", "?")) + ")\n" +
            "Провайдер: " + str(g.get("isp", "?")) + "\n" +
            "ASN: " + str(g.get("asn", "?")) + "\n" +
            "Локация: " + str(g.get("location", "?")) + "\n" +
            "Хостинг: " + ("да" if g.get("hosting") else "нет")
        )

    if not sections:
        return {"error": "Нет данных для анализа. Запусти хотя бы один тест."}

    user_prompt = "Проанализируй результаты сетевых тестов и дай рекомендации:\n\n" + "\n\n".join(sections)

    try:
        headers = {"Content-Type": "application/json"}
        if ZVENO_API_KEY:
            headers["Authorization"] = "Bearer " + ZVENO_API_KEY

        async with httpx.AsyncClient(timeout=120) as client:
            resp = await client.post(
                ZVENO_BASE + "/chat/completions",
                headers=headers,
                json={
                    "model": ZVENO_MODEL,
                    "messages": [
                        {"role": "system", "content": SYSTEM_PROMPT},
                        {"role": "user", "content": user_prompt}
                    ],
                    "temperature": 0.7,
                    "max_tokens": 4000
                }
            )

        if resp.status_code != 200:
            return {"error": "AI API вернул " + str(resp.status_code) + ": " + resp.text[:200]}

        data = resp.json()
        analysis = data["choices"][0]["message"]["content"]
        return {"analysis": analysis, "model": ZVENO_MODEL}

    except httpx.TimeoutException:
        return {"error": "AI не ответил за 120 сек. Попробуйте позже."}
    except Exception as e:
        return {"error": "Ошибка AI: " + str(e)}

# ============================================================
# 📊 SEO-паспорт сайта
# ============================================================
def _whois_raw(server: str, domain: str):
    """Прямой whois-запрос к указанному серверу (порт 43)."""
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(10)
        s.connect((server, 43))
        s.send((domain + '\r\n').encode())
        data = b''
        while True:
            chunk = s.recv(4096)
            if not chunk:
                break
            data += chunk
        s.close()
        return data.decode('utf-8', errors='ignore')
    except Exception as e:
        return f"WHOIS_ERROR: {e}"

def _extract_created_date(text: str):
    """Извлекает дату регистрации из whois-ответа (несколько форматов)."""
    for line in text.split('\n'):
        stripped = line.strip()
        low = stripped.lower()
        if (low.startswith('created:') or low.startswith('created :')
                or low.startswith('registration time:') or low.startswith('domain created:')
                or low.startswith('created date:')):
            if ':' not in stripped:
                continue
            value = stripped.split(':', 1)[1].strip()
            value = value.split('T')[0].split(' ')[0]
            for fmt in ("%Y.%m.%d", "%Y-%m-%d", "%d-%b-%Y", "%Y/%m/%d", "%d.%m.%Y"):
                try:
                    return datetime.strptime(value[:10], fmt)
                except Exception:
                    continue
            m = re.search(r'(19[89]\d|20[0-2]\d)[.\-/](\d{1,2})[.\-/](\d{1,2})', value)
            if m:
                try:
                    return datetime(int(m.group(1)), int(m.group(2)), int(m.group(3)))
                except Exception:
                    pass
    return None

async def _rdap_registration_date(domain: str):
    """Дата регистрации через RDAP bootstrap (rdap.org)."""
    try:
        async with httpx.AsyncClient(timeout=10, follow_redirects=True) as client:
            resp = await client.get(f"https://rdap.org/domain/{domain}")
            if resp.status_code != 200:
                return None
            data = resp.json()
            if data.get("errorCode"):
                return None
            for event in data.get("events", []):
                if event.get("eventAction") == "registration":
                    date_str = event.get("eventDate", "")
                    try:
                        return datetime.fromisoformat(date_str.replace("Z", "+00:00"))
                    except Exception:
                        pass
            return None
    except Exception:
        return None

async def _rdap_nic_ru(domain: str):
    """Прямой RDAP для .ru через nic.ru (работает только для доменов их клиентов)."""
    try:
        async with httpx.AsyncClient(timeout=10, follow_redirects=True) as client:
            resp = await client.get(f"https://rdap.nic.ru/domain/{domain}")
            if resp.status_code != 200:
                return None
            data = resp.json()
            if data.get("errorCode"):
                return None
            for event in data.get("events", []):
                if event.get("eventAction") == "registration":
                    date_str = event.get("eventDate", "")
                    try:
                        return datetime.fromisoformat(date_str.replace("Z", "+00:00"))
                    except Exception:
                        pass
            return None
    except Exception:
        return None

async def _wayback_first_snapshot(domain: str):
    """
    Первый снимок домена в Wayback Machine (порт 443, без ключа, не блокируется провайдером).
    Возвращает datetime первого снимка — это НИЖНЯЯ граница возраста (не точная дата регистрации).
    """
    try:
        async with httpx.AsyncClient(timeout=15) as client:
            resp = await client.get(
                f"https://web.archive.org/cdx/search/cdx?url={domain}&output=json&fl=timestamp&limit=1"
            )
            if resp.status_code != 200:
                return None
            data = resp.json()
            # Формат: [["timestamp"], ["19981212030731"]]
            if not isinstance(data, list) or len(data) < 2:
                return None
            ts = data[1][0]
            if not ts or len(ts) < 8:
                return None
            year = int(ts[0:4]); month = int(ts[4:6]); day = int(ts[6:8])
            if year < 1990 or year > 2030:
                return None
            return datetime(year, month, day)
    except Exception:
        return None

@app.get("/api/seo-passport")
async def seo_passport(request: Request, url: str):
    try:
        return await _seo_passport_impl(request, url)
    except Exception as e:
        import traceback
        tb = traceback.format_exc()
        print("[SEO] TRACEBACK:\n" + tb)
        return {"error": f"Бэкенд упал: {type(e).__name__}: {e} | {tb.splitlines()[-1]}"}

async def _seo_passport_impl(request: Request, url: str):
    client_ip = request.client.host
    now = time.time()
    dns_history[client_ip] = [t for t in dns_history[client_ip] if now - t < WINDOW]
    if len(dns_history[client_ip]) >= RATE_LIMIT_DNS:
        return {"error": f"Лимит исчерпан ({RATE_LIMIT_DNS}/час)."}
    dns_history[client_ip].append(now)

    if not url.startswith(("http://", "https://")):
        url = "https://" + url

    from urllib.parse import urlparse
    parsed = urlparse(url)
    domain = parsed.hostname
    if not domain:
        return {"error": "Некорректный URL"}

    ok, reason = await asyncio.to_thread(is_safe_target, domain)
    if not ok:
        return {"error": reason}

    result = {"domain": domain, "url": url, "categories": {}, "score": 0}

    # 1. IP-репутация (0-10)
    try:
        ip_infos = socket.getaddrinfo(domain, None, socket.AF_INET)
        if ip_infos:
            ip = ip_infos[0][4][0]
            result["ip"] = ip
            blacklist_results = await asyncio.to_thread(_check_dnsbl, ip)
            listed_count = sum(1 for b in blacklist_results if b["listed"])
            listed_names = [b["name"] for b in blacklist_results if b["listed"]]
            if listed_count == 0:
                result["categories"]["ip_reputation"] = {"score": 10, "max": 10, "status": "good", "message": "IP чист"}
            elif listed_count <= 2:
                result["categories"]["ip_reputation"] = {"score": 5, "max": 10, "status": "medium", "message": f"IP в {listed_count} блеклистах ({', '.join(listed_names)})", "blacklists": listed_names}
            else:
                result["categories"]["ip_reputation"] = {"score": 0, "max": 10, "status": "bad", "message": f"IP в {listed_count} блеклистах", "blacklists": listed_names}
    except Exception as e:
        result["categories"]["ip_reputation"] = {"score": 5, "max": 10, "status": "unknown", "message": "Не удалось проверить"}

    # 2. Соседи по IP (0-10)
    try:
        if IP2IO_KEY and "ip" in result:
            async with httpx.AsyncClient(timeout=10) as client:
                resp = await client.get(f"https://api.2ip.io/domains/{result['ip']}?token={IP2IO_KEY}")
                if resp.status_code == 200:
                    domains_data = resp.json()
                    if domains_data.get("domains"):
                        spam_keywords = ["casino", "bet", "porn", "xxx", "spam", "pharma", "loan", "poker"]
                        spam_domains = [d for d in domains_data["domains"] if any(kw in d.lower() for kw in spam_keywords)]
                        spam_count = len(spam_domains)
                        if spam_count == 0:
                            result["categories"]["neighbors"] = {"score": 10, "max": 10, "status": "good", "message": f"Соседи чистые ({len(domains_data['domains'])} сайтов)"}
                        elif spam_count <= 2:
                            result["categories"]["neighbors"] = {"score": 5, "max": 10, "status": "medium", "message": f"Найдено {spam_count} подозрительных сайтов"}
                        else:
                            result["categories"]["neighbors"] = {"score": 0, "max": 10, "status": "bad", "message": f"Много спамных соседей ({spam_count})"}
                    else:
                        result["categories"]["neighbors"] = {"score": 10, "max": 10, "status": "good", "message": "Выделенный IP или мало сайтов"}
        else:
            result["categories"]["neighbors"] = {"score": 5, "max": 10, "status": "unknown", "message": "Не удалось проверить"}
    except Exception as e:
        result["categories"]["neighbors"] = {"score": 5, "max": 10, "status": "unknown", "message": "Ошибка проверки"}

    # 3. SSL-сертификат (0-15)
    try:
        cert = await asyncio.to_thread(_get_ssl_info, domain)
        if "error" not in cert:
            issuer = cert.get("issuer", [])
            issuer_str = str(issuer).lower()
            ev_issuers = ["digicert", "globalsign", "symantec", "geotrust", "thawte", "comodo", "sectigo"]
            if any(issuer in issuer_str for issuer in ev_issuers):
                result["categories"]["ssl"] = {"score": 15, "max": 15, "status": "good", "message": "SSL от надёжного издателя"}
            else:
                result["categories"]["ssl"] = {"score": 10, "max": 15, "status": "medium", "message": "SSL есть (Let's Encrypt или аналог)"}
        else:
            result["categories"]["ssl"] = {"score": 0, "max": 15, "status": "bad", "message": "SSL не установлен"}
    except Exception as e:
        result["categories"]["ssl"] = {"score": 0, "max": 15, "status": "error", "message": str(e)}

    # 4. Security-заголовки (0-20)
    try:
        async with httpx.AsyncClient(timeout=10, follow_redirects=True) as client:
            resp = await client.get(url, headers={"User-Agent": "NetCheck/1.0"})
            headers = {k.lower(): v for k, v in resp.headers.items()}
            sec_headers = {
                "hsts": "strict-transport-security" in headers,
                "csp": "content-security-policy" in headers,
                "xfo": "x-frame-options" in headers,
                "xcto": "x-content-type-options" in headers,
                "referrer_policy": "referrer-policy" in headers
            }
            score = sum(4 for v in sec_headers.values() if v)
            result["categories"]["security_headers"] = {
                "score": score,
                "max": 20,
                "status": "good" if score >= 16 else ("medium" if score >= 8 else "bad"),
                "message": f"{score}/20 security-заголовков",
                "headers": sec_headers
            }
    except Exception as e:
        result["categories"]["security_headers"] = {"score": 0, "max": 20, "status": "error", "message": str(e)}

    # 5. DNS-записи (0-15)
    try:
        async with httpx.AsyncClient(timeout=10) as client:
            dns_types = ["A", "AAAA", "MX", "NS", "TXT"]
            dns_score = 0
            dns_results = {}
            for dtype in dns_types:
                dns_resp = await client.get(f"https://dns.google/resolve?name={domain}&type={dtype}")
                dns_data = dns_resp.json()
                has_record = bool(dns_data.get("Answer"))
                dns_results[dtype] = has_record
                if has_record:
                    dns_score += 3
            result["categories"]["dns_records"] = {
                "score": dns_score,
                "max": 15,
                "status": "good" if dns_score >= 12 else ("medium" if dns_score >= 6 else "bad"),
                "message": f"Найдено {dns_score//3} из 5 критичных записей",
                "records": dns_results
            }
    except Exception as e:
        result["categories"]["dns_records"] = {"score": 0, "max": 15, "status": "error", "message": str(e)}

    # 6. Возраст домена (0-15)
    # Приоритет: точный whois/RDAP (порт 43/443) → если недоступен (провайдер режет) → Wayback Machine (443).
    try:
        age_years = None
        source = "none"
        is_estimate = False  # True если возраст по архиву (нижняя граница), не точная регистрация

        # 6a. Точные источники: whois/RDAP
        if domain.endswith(('.ru', '.su', '.рф')):
            for rdap_fn in (_rdap_nic_ru, _rdap_registration_date):
                reg_date = await rdap_fn(domain)
                if reg_date:
                    age_years = (datetime.now(reg_date.tzinfo) - reg_date).days / 365
                    source = "RDAP"
                    break
            if age_years is None:
                for whois_server in ('whois.cctld.ru', 'whois.nic.ru', 'whois.tcinet.ru'):
                    whois_text = await asyncio.to_thread(_whois_raw, whois_server, domain)
                    if not whois_text.startswith("WHOIS_ERROR"):
                        reg_date = _extract_created_date(whois_text)
                        if reg_date:
                            age_years = (datetime.now() - reg_date).days / 365
                            source = "whois " + whois_server
                            break
        else:
            reg_date = await _rdap_registration_date(domain)
            if reg_date:
                age_years = (datetime.now(reg_date.tzinfo) - reg_date).days / 365
                source = "RDAP"

        # 6b. Fallback: Wayback Machine (порт 443 — не блокируется провайдером)
        if age_years is None:
            wb_date = await _wayback_first_snapshot(domain)
            if wb_date:
                age_years = (datetime.now() - wb_date).days / 365
                source = "Wayback Machine"
                is_estimate = True
                print(f"[SEO] ✅ Возраст {domain} по архиву: с {wb_date.year} г. (~{age_years:.1f} лет)")

        print(f"[SEO] Возраст {domain}: {age_years} лет (источник: {source})")

        if age_years is not None:
            if is_estimate:
                label = f"В сети с {int(datetime.now().year - age_years)} г. (по архиву), ~{age_years:.0f} лет"
            else:
                label = f"Домену {age_years:.1f} лет"
            if age_years >= 3:
                result["categories"]["domain_age"] = {"score": 15, "max": 15, "status": "good", "message": label}
            elif age_years >= 1:
                result["categories"]["domain_age"] = {"score": 10, "max": 15, "status": "medium", "message": label}
            else:
                result["categories"]["domain_age"] = {"score": 5, "max": 15, "status": "bad", "message": f"Домену {age_years*12:.0f} мес (молодой)"}
        else:
            result["categories"]["domain_age"] = {"score": 5, "max": 15, "status": "unknown", "message": "Whois/RDAP/архив не отдали дату"}
    except Exception as e:
        result["categories"]["domain_age"] = {"score": 5, "max": 15, "status": "error", "message": str(e)}

    # 7. Редиректы (0-15)
    try:
        async with httpx.AsyncClient(timeout=10, follow_redirects=True) as client:
            resp = await client.get(url, headers={"User-Agent": "NetCheck/1.0"})
            redirect_count = len(resp.history)
            if redirect_count <= 1:
                result["categories"]["redirects"] = {"score": 15, "max": 15, "status": "good", "message": f"{redirect_count} редирект (оптимально)"}
            elif redirect_count <= 3:
                result["categories"]["redirects"] = {"score": 10, "max": 15, "status": "medium", "message": f"{redirect_count} редиректов (допустимо)"}
            else:
                result["categories"]["redirects"] = {"score": 0, "max": 15, "status": "bad", "message": f"{redirect_count} редиректов (много)"}
    except Exception as e:
        result["categories"]["redirects"] = {"score": 7, "max": 15, "status": "error", "message": str(e)}

    # Считаем общий SEO-score
    total_score = sum(cat["score"] for cat in result["categories"].values())
    total_max = sum(cat["max"] for cat in result["categories"].values())
    result["score"] = round((total_score / total_max) * 100) if total_max > 0 else 0
    result["total_score"] = total_score
    result["total_max"] = total_max
    return result

# ===== Ping =====
@app.get("/api/ping")
async def ping_host(target: str):
    import subprocess, platform
    ok, reason = await asyncio.to_thread(is_safe_target, target)
    if not ok:
        return {"error": reason}
    param = "-n" if platform.system().lower() == "windows" else "-c"
    try:
        result = await asyncio.to_thread(
            subprocess.run, ["ping", param, "4", target],
            capture_output=True, text=True, timeout=15,
            encoding="utf-8", errors="ignore"
        )
        return {"target": target, "output": result.stdout}
    except subprocess.TimeoutExpired:
        return {"target": target, "error": "Таймаут (15 сек)"}
    except Exception as e:
        return {"target": target, "error": str(e)}

@app.get("/api/my-ip")
async def my_ip(request: Request):
    return {"ip": request.client.host}

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8000)