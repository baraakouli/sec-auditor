import ipaddress
import logging
import re
import socket
import time
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import urljoin, urlparse

import nmap
import requests
import urllib3

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
log = logging.getLogger("scanner")


class ScanError(Exception):
    """خطأ متوقع تُعرض رسالته العربية مباشرة للمستخدم."""
    pass


class BlockedTargetError(ScanError):
    """خطأ مخصص للأهداف الداخلية أو التحويلات المحظورة أمنياً (حماية SSRF)."""
    pass


MAX_INPUT_LEN = 300
MAX_REDIRECTS = 4
HTTP_BUDGET_SECONDS = 30
USER_AGENT = (
    "Mozilla/5.0 (compatible; WebSecurityAuditor/2.1; +https://github.com)"
)

# أهم 10 منافذ حساسة (منافذ الويب 80/443 يتم التحقق منها عبر فحص الترويسات)
TARGET_PORTS = "21,22,23,25,53,139,445,3306,3389,8080"
NMAP_ARGS = (
    f"-sT -p {TARGET_PORTS} -T4 --max-retries 1 "
    "--initial-rtt-timeout 500ms --max-rtt-timeout 1200ms "
    "--host-timeout 15s -Pn -n"
)

DOMAIN_RE = re.compile(
    r"(?=.{4,253}\Z)"
    r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+"
    r"(?:[a-z]{2,63}|xn--[a-z0-9-]{1,59})"
)
VERSION_RE = re.compile(r"/\d+|\d+\.\d+")
HSTS_MAX_AGE_RE = re.compile(r"\bmax-age\s*=\s*(\d+)", re.IGNORECASE)
CSP_FRAME_ANCESTORS_RE = re.compile(r"(?:^|;)\s*frame-ancestors\s+([^;]+)", re.IGNORECASE)
CSP_SCRIPT_SRC_RE = re.compile(r"(?:^|;)\s*script-src\s+([^;]+)", re.IGNORECASE)
CSP_DEFAULT_SRC_RE = re.compile(r"(?:^|;)\s*default-src\s+([^;]+)", re.IGNORECASE)

SAFE_REFERRERS = {
    "no-referrer",
    "same-origin",
    "origin",
    "strict-origin",
    "origin-when-cross-origin",
    "strict-origin-when-cross-origin",
}
WEAK_REFERRERS = {"unsafe-url", "no-referrer-when-downgrade"}
VALID_REFERRERS = SAFE_REFERRERS | WEAK_REFERRERS
OPEN_FRAME_ANCESTORS = {"*", "http:", "https:"}

LEAK_HEADERS = (
    ("x-powered-by", "X-Powered-By"),
    ("x-aspnet-version", "X-AspNet-Version"),
    ("x-aspnetmvc-version", "X-AspNetMvc-Version"),
    ("x-generator", "X-Generator"),
)

MSG_INVALID = "الرجاء إدخال رابط أو دومين صالح، مثل example.com"


def extract_domain(raw):
    """
    ينظف مدخل المستخدم (رابط أو اسم نطاق) ويستخرج منه دومين صالح بصيغة ASCII.
    يرفض عناوين الـ IP، البروتوكولات غير HTTP/HTTPS، وأحرف التحكم أو الطول الزائد.
    """
    if not isinstance(raw, str):
        raise ScanError(MSG_INVALID)
    raw = raw.strip()
    if not raw or len(raw) > MAX_INPUT_LEN or any(ord(c) < 33 for c in raw):
        raise ScanError(MSG_INVALID)
    try:
        parts = urlparse(raw if "://" in raw else "http://" + raw)
        host = parts.hostname
        _ = parts.port
    except ValueError:
        raise ScanError(MSG_INVALID) from None
    if parts.scheme not in ("http", "https") or not host:
        raise ScanError(MSG_INVALID)
    try:
        host = host.rstrip(".").encode("idna").decode("ascii").lower()
    except UnicodeError:
        raise ScanError(MSG_INVALID) from None
    if not DOMAIN_RE.fullmatch(host):
        raise ScanError("الدومين غير صالح. أدخل اسم دومين مثل example.com (عناوين IP غير مسموحة).")
    return host


def is_public_ip(value):
    """
    يتحقق أن عنوان الـ IP عام وقابل للوصول من الإنترنت فقط.
    يفك عناوين IPv4 المضمّنة داخل IPv6 لمنع الالتفاف على فلاتر SSRF، ويرفض أي نطاق داخلي أو محجوز.
    """
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        return False
    if ip.version == 6 and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    blocked = (
        ip.is_private or ip.is_loopback or ip.is_reserved or ip.is_multicast
        or ip.is_link_local or ip.is_unspecified
    )
    return ip.is_global and not blocked


def resolve_public_ip(domain):
    """
    يحلّ الدومين عبر DNS ويجلب كل عناوين الـ IP المرتبطة به.
    يرفض الفحص فوراً (BlockedTargetError) إن أشار أي سجل إلى عنوان داخلي، ويعيد أول عنوان عام مع تفضيل IPv4.
    """
    try:
        infos = socket.getaddrinfo(domain, None, proto=socket.IPPROTO_TCP)
    except OSError:
        raise ScanError("تعذّر العثور على هذا الدومين. تأكد من كتابته بشكل صحيح.") from None
    ips = []
    for info in infos:
        addr = info[4][0].split("%")[0]
        if addr not in ips:
            ips.append(addr)
    if not ips:
        raise ScanError("تعذّر العثور على عنوان IP لهذا الدومين.")
    if not all(is_public_ip(a) for a in ips):
        raise BlockedTargetError("هذا الدومين يشير إلى عنوان داخلي أو محجوز، ولا يمكن فحصه.")
    ips.sort(key=lambda a: ipaddress.ip_address(a).version)
    return ipaddress.ip_address(ips[0])


PORT_RISK = {
    445: (15, "SMB مكشوف للإنترنت؛ ثغرات خطيرة (مثل EternalBlue) وهجمات فدية، يجب حظره فوراً."),
    23: (15, "Telnet بروتوكول غير مشفّر، يجب إغلاقه فوراً."),
    3389: (15, "RDP (سطح المكتب البعيد) هدف متكرر لهجمات التخمين."),
    139: (12, "NetBIOS مشاركة ملفات قديمة تكشف معلومات الشبكة؛ يجب حظرها خارجياً."),
    3306: (12, "MySQL مكشوفة للإنترنت؛ يفضّل حصرها محلياً (127.0.0.1)."),
    21: (10, "FTP ينقل كلمات المرور دون تشفير؛ استخدم SFTP."),
    53: (4, "DNS: تأكد من تعطيل نقل المنطقة (Zone Transfer) والاستعلام المتكرر المفتوح."),
    25: (3, "SMTP: تأكد من منع الترحيل المفتوح (Open Relay)."),
    8080: (3, "منفذ ويب بديل (8080)؛ تأكد أنه لا يكشف لوحة تحكم أو بيئة تطوير."),
    22: (2, "SSH: قيّد الوصول بالمفاتيح وجدار الحماية."),
}
SAFE_PORTS = {80, 443, 8443}
DEFAULT_PENALTY = 5
PORTS_MAX = 40


def scan_ports(ip):
    """
    يفحص المنافذ الحساسة العشرة على عنوان IP عام باستخدام Nmap (TCP Connect).
    يحسب علامة المنافذ من 40 بناءً على خطورة المنافذ المفتوحة، ويعلّم النتيجة بـ all_filtered إذا حُجبت كلها.
    """
    ip_obj = ipaddress.ip_address(ip)
    if not is_public_ip(str(ip_obj)):
        raise BlockedTargetError("هذا العنوان لا يمكن فحصه.")
    args = NMAP_ARGS + (" -6" if ip_obj.version == 6 else "")
    try:
        nm = nmap.PortScanner()
        nm.scan(hosts=str(ip_obj), arguments=args, timeout=25)
    except Exception:
        log.exception("nmap failed")
        raise ScanError("تعذّر إكمال فحص البورتات حالياً.") from None

    hosts = nm.all_hosts()
    if not hosts or not nm[hosts[0]].all_protocols():
        raise ScanError("انتهت مهلة فحص البورتات أو أن جدار الحماية يحجب الفحص.")

    open_ports, penalty, filtered_count, total_scanned = [], 0, 0, 0
    for host in hosts:
        for proto in nm[host].all_protocols():
            for port, info in sorted(nm[host][proto].items()):
                total_scanned += 1
                state = info.get("state")
                if state == "filtered":
                    filtered_count += 1
                    continue
                if state != "open":
                    continue
                cost, note = PORT_RISK.get(
                    port, (0 if port in SAFE_PORTS else DEFAULT_PENALTY, "")
                )
                penalty += cost
                open_ports.append({
                    "port": port,
                    "protocol": proto,
                    "service": info.get("name") or "unknown",
                    "risk": "high" if cost >= 10 else ("medium" if cost > 0 else "low"),
                    "note": note,
                })

    all_filtered = total_scanned > 0 and filtered_count == total_scanned

    return {
        "ok": True,
        "open": open_ports,
        "score": max(0, PORTS_MAX - penalty),
        "max": PORTS_MAX,
        "all_filtered": all_filtered,
    }


CSP_VALUE = "default-src 'self'; frame-ancestors 'self'; base-uri 'self'; form-action 'self'"
SECURITY_HEADERS = [
    {"name": "Strict-Transport-Security", "weight": 12, "value": "max-age=31536000; includeSubDomains",
     "why": "يُجبر المتصفح على استخدام HTTPS دائماً، فيحمي الزوار من خفض التشفير وسرقة الجلسات."},
    {"name": "Content-Security-Policy", "weight": 14, "value": CSP_VALUE,
     "why": "يحدد المصادر المسموح بتحميلها في صفحتك، وهو خط الدفاع الأهم ضد هجمات XSS وحقن السكربتات."},
    {"name": "X-Frame-Options", "weight": 10, "value": "SAMEORIGIN",
     "why": "يمنع عرض موقعك داخل إطار (iframe) في موقع آخر، فيحميك من هجمات Clickjacking."},
    {"name": "X-Content-Type-Options", "weight": 8, "value": "nosniff",
     "why": "يمنع المتصفح من تخمين نوع الملفات، فيقلل خطر تنفيذ ملف خبيث على أنه سكربت."},
    {"name": "Referrer-Policy", "weight": 6, "value": "strict-origin-when-cross-origin",
     "why": "يتحكم في كمية معلومات الرابط المُرسَلة إلى المواقع الأخرى، فيحفظ خصوصية زوارك."},
    {"name": "Permissions-Policy", "weight": 5, "value": "geolocation=(), microphone=(), camera=()",
     "why": "يحدد ميزات المتصفح (الكاميرا، الميكروفون، الموقع) التي يُسمح للصفحة باستخدامها."},
    {"name": "إخفاء بصمة السيرفر (Server / X-Powered-By)", "weight": 5, "value": "off", "is_leak_check": True,
     "why": "إخفاء إصدارات السيرفر ولغة البرمجة يمنع المهاجمين من البحث عن ثغرات جاهزة (CVEs) لإصدارك."},
]
HEADERS_MAX = sum(h["weight"] for h in SECURITY_HEADERS)  # = 60


def _peer_is_public(resp):
    """
    يتحقق من عنوان الـ IP الفعلي للسوكت بعد الاتصال لكشف هجمات DNS Rebinding.
    يعمل بمبدأ Fail-Closed: إذا تعذّر استخراج السوكت يرفض الاتصال ويسجّل تحذيراً.
    """
    try:
        conn = getattr(resp.raw, "_connection", None)
        sock = getattr(conn, "sock", None)
        if sock is None:
            fp = getattr(resp.raw, "_fp", None)
            raw_sock = getattr(getattr(fp, "fp", None), "raw", None)
            sock = getattr(raw_sock, "_sock", None)
        if sock is None:
            log.warning("peer socket unavailable; failing closed")
            return False
        peer = sock.getpeername()[0]
    except Exception:
        log.warning("failed to inspect peer socket; failing closed", exc_info=True)
        return False
    return is_public_ip(peer.split("%")[0])


def _fetch(url, deadline, verify_ssl=True):
    """
    يجلب ترويسات HTTP من الرابط مع متابعة التحويلات يدوياً (بحد أقصى MAX_REDIRECTS).
    يتجاهل بروكسي البيئة، يلتزم بميزانية الوقت (deadline)، ويفحص كل وجهة تحويل لمنع SSRF.
    """
    session = requests.Session()
    session.trust_env = False  # تجاهل أي HTTP_PROXY/HTTPS_PROXY في بيئة السيرفر
    checked_hosts = set()
    try:
        for _ in range(MAX_REDIRECTS + 1):
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise ScanError("انتهت مهلة جلب ترويسات الموقع.")
            parts = urlparse(url)
            try:
                host = extract_domain(parts.hostname or "")
                port_ok = parts.port in (None, 80, 443, 8080, 8443)
            except (ScanError, ValueError):
                raise BlockedTargetError("حوّل الموقع الطلب إلى عنوان غير مسموح بفحصه.") from None
            if parts.scheme not in ("http", "https") or not port_ok:
                raise BlockedTargetError("حوّل الموقع الطلب إلى عنوان غير مسموح بفحصه.")
            if host not in checked_hosts:
                resolve_public_ip(host)
                checked_hosts.add(host)

            req_timeout = (min(4.0, remaining), min(7.0, remaining))
            resp = session.get(
                url, headers={"User-Agent": USER_AGENT}, timeout=req_timeout,
                allow_redirects=False, stream=True, verify=verify_ssl,
            )
            try:
                if not _peer_is_public(resp):
                    raise BlockedTargetError("هذا الموقع يشير إلى عنوان داخلي أو محجوز.")
                if resp.is_redirect and "Location" in resp.headers:
                    url = urljoin(url, resp.headers["Location"])
                    continue
                return url, resp.status_code, dict(resp.headers), verify_ssl
            finally:
                resp.close()
        raise ScanError("الموقع يحوّل الطلب عدداً كبيراً من المرات.")
    finally:
        session.close()


def _validate_header(name, value, headers, is_https):
    """
    يقيّم وجود الترويسة الأمنية وصحة قيمتها فعلياً وليس مجرد وجودها الشكلي.
    يعيد ثنائية (مقبولة أمنياً: bool، القيمة المعروضة أو سبب الرفض: str | None).
    """
    if name == "Strict-Transport-Security":
        if not is_https or not value:
            return False, None
        m = HSTS_MAX_AGE_RE.search(value)
        # الحد الأدنى المقبول أمنياً 6 أشهر (15768000 ثانية)
        if not m or int(m.group(1)) < 15768000:
            return False, f"ضعيف ({value[:150]})"
        return True, value[:200]

    if name == "Content-Security-Policy":
        if not value or not value.strip():
            return False, None
        # نتحقق من script-src أولاً لأنه يطغى على default-src، وإلا نرجع لـ default-src
        m = CSP_SCRIPT_SRC_RE.search(value) or CSP_DEFAULT_SRC_RE.search(value)
        if not m:
            return False, f"غير كافٍ لحماية XSS ({value[:150]})"
        tokens = m.group(1).strip().split()
        if not tokens or tokens == ["*"]:
            return False, f"ضعيف: يسمح بجميع المصادر ({value[:150]})"
        return True, value[:200]

    if name == "X-Frame-Options":
        if value:
            parts = [p.strip().lower() for p in value.split(",") if p.strip()]
            if parts and all(p in ("deny", "sameorigin") for p in parts):
                return True, value[:200]
        csp = headers.get("content-security-policy", "")
        m = CSP_FRAME_ANCESTORS_RE.search(csp)
        if m:
            ancestors = m.group(1).strip()
            tokens = [t.lower() for t in ancestors.split()]
            if tokens and not any(t in OPEN_FRAME_ANCESTORS for t in tokens):
                return True, f"(مغطّى عبر CSP: frame-ancestors {ancestors[:80]})"
        return False, None

    if name == "X-Content-Type-Options":
        if value:
            parts = [p.strip().lower() for p in value.split(",") if p.strip()]
            if parts and all(p == "nosniff" for p in parts):
                return True, value[:200]
        return False, None

    if name == "Referrer-Policy":
        if not value or not value.strip():
            return False, None
        # حسب معيار W3C، المتصفح يعتمد آخر قيمة صالحة في القائمة المفصولة بفواصل
        tokens = [t.strip().lower() for t in value.split(",") if t.strip()]
        valid = [t for t in tokens if t in VALID_REFERRERS]
        if not valid:
            return False, f"غير صالح ({value[:100]})"
        effective = valid[-1]
        if effective in WEAK_REFERRERS:
            return False, f"قيمة غير آمنة ({effective})"
        return True, value[:200]

    if value is not None and value.strip():
        return True, value[:200]
    return False, None


def check_headers(domain):
    """
    يتصل بالموقع (HTTPS ثم يتعامل بذكاء مع أخطاء SSL أو يتراجع لـ HTTP) ويفحص الترويسات السبع.
    يحسب علامة الترويسات من 60، يولّد أوامر إصلاح Nginx/Apache، ويكشف تسريب بصمة السيرفر وأخطاء الشهادة.
    """
    overall_deadline = time.monotonic() + HTTP_BUDGET_SECONDS

    def _try(scheme, verify):
        if time.monotonic() >= overall_deadline:
            return None, False
        attempt_deadline = min(overall_deadline, time.monotonic() + 10)
        try:
            return _fetch(f"{scheme}://{domain}/", attempt_deadline, verify_ssl=verify), False
        except BlockedTargetError:
            raise
        except requests.exceptions.SSLError:
            return None, True
        except (requests.RequestException, ScanError):
            return None, False

    initial_scheme = "https"
    result, ssl_failed = _try("https", True)

    if result is None and ssl_failed:
        # المنفذ 443 استجاب لكن الشهادة منتهية/غير موثوقة -> نعيد فوراً بدون تحقق SSL
        result, _ = _try("https", False)

    if result is None:
        initial_scheme = "http"
        result, ssl_failed = _try("http", True)
        if result is None and ssl_failed:
            # الموقع حوّل من HTTP إلى HTTPS بشهادة غير صالحة
            result, _ = _try("http", False)

    if result is None:
        raise ScanError("تعذّر الاتصال بالموقع عبر HTTP أو HTTPS لفحص الترويسات.")

    final_url, status, raw, ssl_verified = result
    is_https = final_url.startswith("https://") and ssl_verified
    ssl_error = final_url.startswith("https://") and not ssl_verified
    headers = {k.lower(): v for k, v in raw.items()}
    items, earned = [], 0

    for spec in SECURITY_HEADERS:
        if spec.get("is_leak_check"):
            leaks = []
            for key, label in LEAK_HEADERS:
                val = (headers.get(key) or "").strip()
                if val:
                    leaks.append(f"{label}: {val}")
            srv = headers.get("server", "").strip()
            if srv and VERSION_RE.search(srv):
                leaks.append(f"Server: {srv}")
            present = len(leaks) == 0
            display_val = "مخفي (آمن)" if present else f"مكشوف ({' | '.join(leaks)[:180]})"
            nginx_fix = "server_tokens off; fastcgi_hide_header X-Powered-By;"
            apache_fix = "ServerTokens Prod\nHeader unset X-Powered-By"
        else:
            raw_val = headers.get(spec["name"].lower())
            present, display_val = _validate_header(
                spec["name"], raw_val, headers, is_https
            )
            nginx_fix = f'add_header {spec["name"]} "{spec["value"]}" always;'
            apache_fix = f'Header always set {spec["name"]} "{spec["value"]}"'

        earned += spec["weight"] if present else 0
        items.append({
            "name": spec["name"],
            "present": present,
            "value": display_val,
            "why": spec["why"],
            "nginx": nginx_fix,
            "apache": apache_fix,
        })

    return {
        "ok": True,
        "items": items,
        "present": sum(i["present"] for i in items),
        "total": len(items),
        "https": is_https,
        "ssl_error": ssl_error,
        "final_url": final_url,
        "initial_port": 443 if initial_scheme == "https" else 80,
        "status": status,
        "score": earned,
        "max": HEADERS_MAX,
    }


def _safe(fn, *args):
    """
    غلاف حماية لتشغيل كل وحدة فحص بشكل معزول.
    يمنع فشل أحد الفحصين من إيقاف الآخر ويحوّل الاستثناءات لقاموس موحّد {"ok": False, "error": ...}.
    """
    try:
        return fn(*args)
    except ScanError as exc:
        return {"ok": False, "error": str(exc)}
    except Exception:
        log.exception("unexpected scan error")
        return {"ok": False, "error": "حدث خطأ أثناء هذا الجزء من الفحص."}


def _grade(score):
    """
    يحوّل النسبة المئوية النهائية (0–100) إلى تقدير حرفي (A–F)، وصف عربي، ومستوى لوني للواجهة.
    """
    if score >= 90:
        return "A", "ممتاز", "good"
    if score >= 75:
        return "B", "جيد", "good"
    if score >= 60:
        return "C", "متوسط", "warn"
    if score >= 40:
        return "D", "ضعيف", "bad"
    return "F", "حرج", "bad"


def run_audit(raw_target):
    """
    نقطة الدخول الرئيسية للتدقيق: تنظّف الدومين، تجلب الـ IP، وتشغّل فحص المنافذ والترويسات بالتوازي.
    تدمج النتائج، تستنتج منفذ الويب المفتوح على الدومين الأصلي، وتطبق سقوف التقييم النهائي.
    """
    domain = extract_domain(raw_target)
    ip = str(resolve_public_ip(domain))

    with ThreadPoolExecutor(max_workers=2) as pool:
        f_ports = pool.submit(_safe, scan_ports, ip)
        f_heads = pool.submit(_safe, check_headers, domain)
        ports, headers = f_ports.result(), f_heads.result()

    all_filtered = ports.pop("all_filtered", False)
    initial_port = headers.pop("initial_port", None)

    if ports.get("ok"):
        if headers.get("ok"):
            web_port = initial_port or (443 if headers.get("https") else 80)
            if not any(p["port"] == web_port for p in ports["open"]):
                ports["open"].append({
                    "port": web_port,
                    "protocol": "tcp",
                    "service": "https" if web_port == 443 else "http",
                    "risk": "low",
                    "note": "",
                })
                ports["open"].sort(key=lambda p: p["port"])
        elif all_filtered:
            ports = {"ok": False, "error": "جدار الحماية يحجب الفحص أو السيرفر غير مستجيب."}

    earned = possible = 0
    for part in (ports, headers):
        if part.get("ok"):
            earned += part["score"]
            possible += part["max"]

    partial = not (ports.get("ok") and headers.get("ok"))
    score = {"value": None, "grade": "—", "label": "غير متاح", "level": "warn", "partial": partial}
    if possible:
        value = round(earned * 100 / possible)
        # إذا كان الموقع يعمل بدون HTTPS صالح، السقف الأعلى للتقييم 65 (C)
        if headers.get("ok") and not headers.get("https"):
            value = min(value, 65)
        # إذا فشل الاتصال بالويب كلياً ونجح فحص البورتات فقط، السقف الأعلى 40 (D)
        if not headers.get("ok"):
            value = min(value, 40)
        grade, label, level = _grade(value)
        score = {"value": value, "grade": grade, "label": label, "level": level, "partial": partial}

    return {"domain": domain, "ip": ip, "score": score, "ports": ports, "headers": headers}
