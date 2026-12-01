import ipaddress
import re
import socket
import nmap
import requests
import urllib3

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)


class ScanError(Exception):
    """خطأ متوقع تُعرض رسالته مباشرة للمستخدم."""
    pass


USER_AGENT = "Mozilla/5.0 (compatible; WebSecurityAuditor/2.1)"

# أهم 10 منافذ للفحص
TARGET_PORTS = "21,22,23,25,80,443,3306,3389,8080,8443"

NMAP_ARGS = (
    f"-sT -p {TARGET_PORTS} -T4 --max-retries 1 "
    "--initial-rtt-timeout 500ms --max-rtt-timeout 1200ms "
    "--host-timeout 12s -Pn -n"
)

# التأكد أن المدخل اسم دومين نظيف فقط (يمنع حقن الأوامر وعناوين IP)
DOMAIN_RE = re.compile(r"^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")
VERSION_RE = re.compile(r"\d+\.\d+")

PORT_RISK = {
    23: (15, "Telnet بروتوكول غير مشفّر، يجب إغلاقه فوراً."),
    3389: (15, "RDP (سطح المكتب البعيد) هدف متكرر لهجمات التخمين."),
    3306: (12, "MySQL مكشوفة للإنترنت؛ يفضّل حصرها محلياً (127.0.0.1)."),
    21: (10, "FTP ينقل كلمات المرور دون تشفير؛ استخدم SFTP."),
    25: (3, "SMTP: تأكد من منع الترحيل المفتوح (Open Relay)."),
    8080: (3, "منفذ ويب بديل (8080)؛ تأكد أنه لا يكشف لوحة تحكم أو بيئة تطوير."),
    22: (2, "SSH: قيّد الوصول بالمفاتيح وجدار الحماية."),
}
SAFE_PORTS = {80, 443, 8443}
PORTS_MAX = 40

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
HEADERS_MAX = 60


def extract_domain(raw):
    """يستخرج اسم الدومين فقط ويتأكد من نظافته."""
    if not isinstance(raw, str) or len(raw.strip()) > 300:
        raise ScanError("الرجاء إدخال رابط أو دومين صالح، مثل example.com")

    clean = raw.strip().lower()
    clean = clean.replace("https://", "").replace("http://", "")
    host = clean.split("/")[0].split("?")[0].split("#")[0].split(":")[0].rstrip(".")

    if not DOMAIN_RE.fullmatch(host):
        raise ScanError("الدومين غير صالح. أدخل اسم دومين مثل example.com (عناوين IP غير مسموحة).")
    return host


def resolve_public_ip(domain):
    """يجلب الـ IP ويتأكد أنه عام وليس شبكة داخلية (حماية SSRF)."""
    try:
        ip_str = socket.gethostbyname(domain)
    except socket.gaierror:
        raise ScanError("تعذّر العثور على هذا الدومين. تأكد من كتابته بشكل صحيح.")

    ip = ipaddress.ip_address(ip_str)
    if not ip.is_global or ip.is_multicast:
        raise ScanError("هذا الدومين يشير إلى عنوان داخلي أو محجوز، ولا يمكن فحصه.")
    return ip_str


def scan_ports(ip):
    """يفحص البورتات العشرة عبر Nmap ويحسب العلامة من 40."""
    try:
        nm = nmap.PortScanner()
        nm.scan(hosts=ip, arguments=NMAP_ARGS, timeout=25)
    except Exception:
        return {"ok": False, "error": "انتهت مهلة فحص البورتات أو تعذّر إكماله."}

    if ip not in nm.all_hosts() or "tcp" not in nm[ip]:
        return {"ok": False, "error": "انتهت مهلة فحص البورتات أو أن جدار الحماية يحجب الفحص."}

    open_ports = []
    penalty = 0
    filtered_count = 0
    tcp_ports = nm[ip]["tcp"]

    for port, info in sorted(tcp_ports.items()):
        state = info.get("state")
        if state == "filtered":
            filtered_count += 1
            continue
        if state != "open":
            continue

        cost, note = PORT_RISK.get(port, (0 if port in SAFE_PORTS else 5, ""))
        penalty += cost
        open_ports.append({
            "port": port,
            "protocol": "tcp",
            "service": info.get("name") or "unknown",
            "risk": "high" if cost >= 10 else ("medium" if cost > 0 else "low"),
            "note": note,
        })

    if len(tcp_ports) > 0 and filtered_count == len(tcp_ports):
        return {"ok": False, "error": "جدار الحماية الخاص بالموقع يحجب فحص البورتات (Filtered)."}

    return {"ok": True, "open": open_ports, "score": max(0, PORTS_MAX - penalty), "max": PORTS_MAX}


def check_headers(domain):
    """يتصل بالموقع ويفحص الترويسات الأمنية السبع ويحسب العلامة من 60."""
    req_headers = {"User-Agent": USER_AGENT}
    ssl_verified = True

    try:
        resp = requests.get(f"https://{domain}", headers=req_headers, timeout=8, stream=True)
    except requests.exceptions.SSLError:
        ssl_verified = False
        try:
            resp = requests.get(f"https://{domain}", headers=req_headers, timeout=8, verify=False, stream=True)
        except requests.RequestException:
            return {"ok": False, "error": "تعذّر الاتصال بالموقع عبر HTTPS."}
    except requests.RequestException:
        try:
            resp = requests.get(f"http://{domain}", headers=req_headers, timeout=8, verify=False, stream=True)
        except requests.RequestException:
            return {"ok": False, "error": "تعذّر الاتصال بالموقع عبر HTTP أو HTTPS."}

    is_https = resp.url.startswith("https://") and ssl_verified
    headers = {k.lower(): v for k, v in resp.headers.items()}
    items = []
    earned = 0

    for spec in SECURITY_HEADERS:
        if spec.get("is_leak_check"):
            leaks = []
            x_pow = (headers.get("x-powered-by") or "").strip()
            srv = (headers.get("server") or "").strip()
            if x_pow:
                leaks.append(f"X-Powered-By: {x_pow}")
            if srv and VERSION_RE.search(srv):
                leaks.append(f"Server: {srv}")

            present = len(leaks) == 0
            display_val = "مخفي (آمن)" if present else f"مكشوف ({' | '.join(leaks)[:180]})"
            nginx_fix = "server_tokens off; fastcgi_hide_header X-Powered-By;"
            apache_fix = "ServerTokens Prod\nHeader unset X-Powered-By"
        else:
            name = spec["name"]
            val = (headers.get(name.lower()) or "").strip()
            present, display_val = False, None

            if name == "Strict-Transport-Security":
                if is_https and val and "max-age=0" not in val.lower().replace(" ", ""):
                    present, display_val = True, val[:200]
            elif name == "X-Frame-Options":
                if any(k in val.lower() for k in ("deny", "sameorigin")):
                    present, display_val = True, val[:200]
                elif "frame-ancestors" in headers.get("content-security-policy", "").lower():
                    present, display_val = True, "(مغطّى عبر CSP: frame-ancestors)"
            elif name == "X-Content-Type-Options":
                if "nosniff" in val.lower():
                    present, display_val = True, val[:200]
            elif val:
                present, display_val = True, val[:200]

            nginx_fix = f'add_header {name} "{spec["value"]}" always;'
            apache_fix = f'Header always set {name} "{spec["value"]}"'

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
        "status": resp.status_code,
        "score": earned,
        "max": HEADERS_MAX,
    }


def _grade(score):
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
    """الدالة الرئيسية: تشغّل فحص البورتات ثم الترويسات وتحسب التقييم النهائي."""
    domain = extract_domain(raw_target)
    ip = resolve_public_ip(domain)

    ports = scan_ports(ip)
    headers = check_headers(domain)

    # إذا نجح الاتصال بالويب ولم يظهر البورت في Nmap نضيفه تلقائياً
    if ports.get("ok") and headers.get("ok") and not ports.get("open"):
        web_port = 443 if headers.get("https") else 80
        ports["open"].append({
            "port": web_port,
            "protocol": "tcp",
            "service": "https" if web_port == 443 else "http",
            "risk": "low",
            "note": "",
        })

    earned = possible = 0
    for part in (ports, headers):
        if part.get("ok"):
            earned += part["score"]
            possible += part["max"]

    score = {"value": None, "grade": "—", "label": "غير متاح", "level": "warn"}
    if possible:
        value = round(earned * 100 / possible)
        if headers.get("ok") and not headers.get("https"):
            value = min(value, 65)
        if not headers.get("ok"):
            value = min(value, 40)
        grade, label, level = _grade(value)
        score = {"value": value, "grade": grade, "label": label, "level": level}

    return {"domain": domain, "ip": ip, "score": score, "ports": ports, "headers": headers}
