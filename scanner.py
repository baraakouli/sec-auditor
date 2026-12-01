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


# تعبير قياسي للتأكد أن المدخل هو اسم دومين نظيف وليس أوامر أو رموز غريبة
DOMAIN_RE = re.compile(r"^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")

# أهم 10 منافذ حساسة وتقييم خطورتها
TARGET_PORTS = "21,22,23,25,53,139,445,3306,3389,8080"
PORT_RISK = {
    445: (15, "SMB مكشوف للإنترنت؛ عرضة لهجمات الفدية."),
    23: (15, "Telnet بروتوكول غير مشفّر، يجب إغلاقه فوراً."),
    3389: (15, "RDP سطح المكتب البعيد؛ هدف متكرر للتخمين."),
    139: (12, "NetBIOS مشاركة ملفات قديمة تكشف معلومات الشبكة."),
    3306: (12, "قاعدة بيانات MySQL مكشوفة للإنترنت."),
    21: (10, "FTP ينقل البيانات بدون تشفير؛ استخدم SFTP."),
    53: (4, "DNS: تأكد من إغلاق Zone Transfer."),
    25: (3, "SMTP: تأكد من منع Open Relay."),
    8080: (3, "منفذ ويب بديل؛ تأكد أنه لا يكشف لوحة تحكم."),
    22: (2, "SSH: يُفضل تقييده بالمفاتيح وجدار الحماية."),
}

# الترويسات الأمنية المطلوب فحص وجودها
SECURITY_HEADERS = [
    {"name": "Strict-Transport-Security", "weight": 15, "value": "max-age=31536000",
     "why": "يجبر المتصفح على استخدام HTTPS دائماً."},
    {"name": "Content-Security-Policy", "weight": 15, "value": "default-src 'self'",
     "why": "يمنع تنفيذ السكربتات الخبيثة (حماية أساسية ضد XSS)."},
    {"name": "X-Frame-Options", "weight": 10, "value": "SAMEORIGIN",
     "why": "يمنع تضمين موقعك داخل iframe (حماية ضد Clickjacking)."},
    {"name": "X-Content-Type-Options", "weight": 10, "value": "nosniff",
     "why": "يمنع المتصفح من تخمين نوع الملفات وتشغيلها ككود."},
    {"name": "Referrer-Policy", "weight": 10, "value": "strict-origin-when-cross-origin",
     "why": "يحمي خصوصية الروابط عند انتقال الزائر لموقع آخر."},
]


def extract_domain(raw_input):
    """تنظيف الرابط واستخراج الدومين فقط ومنع أي رموز حقن أوامر."""
    clean = raw_input.strip().lower()
    clean = clean.replace("https://", "").replace("http://", "").split("/")[0].split(":")[0]
    if not DOMAIN_RE.match(clean):
        raise ScanError("الرجاء إدخال اسم دومين صالح مثل example.com")
    return clean


def resolve_public_ip(domain):
    """جلب الـ IP والتأكد أنه عنوان عام وليس شبكة داخلية (حماية SSRF)."""
    try:
        ip_str = socket.gethostbyname(domain)
    except socket.gaierror:
        raise ScanError("تعذّر العثور على هذا الدومين. تأكد من كتابته بشكل صحيح.")

    ip_obj = ipaddress.ip_address(ip_str)
    if not ip_obj.is_global:
        raise ScanError("ممنوع فحص عناوين الشبكة الداخلية أو المحلية!")
    return ip_str


def scan_ports(ip):
    """فحص البورتات العشرة الحساسة مع مهلة زمنية وحماية من الانهيار."""
    nm = nmap.PortScanner()
    try:
        nm.scan(
            hosts=ip,
            arguments=f"-sT -p {TARGET_PORTS} -T4 --host-timeout 15s -Pn -n",
            timeout=20,
        )
    except Exception:
        return {
            "ok": False,
            "open": [],
            "score": 0,
            "max": 40,
            "error": "انتهت مهلة فحص البورتات أو أن جدار الحماية يحجب الفحص.",
        }

    open_ports = []
    penalty = 0

    if ip in nm.all_hosts() and "tcp" in nm[ip]:
        for port, info in sorted(nm[ip]["tcp"].items()):
            if info.get("state") == "open":
                cost, note = PORT_RISK.get(port, (5, ""))
                penalty += cost
                open_ports.append({
                    "port": port,
                    "protocol": "tcp",
                    "service": info.get("name", "unknown"),
                    "risk": "high" if cost >= 10 else "medium",
                    "note": note,
                })

    return {"ok": True, "open": open_ports, "score": max(0, 40 - penalty), "max": 40}


def check_headers(domain):
    """الاتصال بالموقع (بمهلة 8 ثوانٍ) وفحص وجود الترويسات الأمنية."""
    headers_req = {"User-Agent": "Mozilla/5.0"}
    try:
        resp = requests.get(f"https://{domain}", headers=headers_req, timeout=8, verify=False)
    except requests.RequestException:
        try:
            resp = requests.get(f"http://{domain}", headers=headers_req, timeout=8)
        except requests.RequestException:
            return {"ok": False, "error": "تعذّر الاتصال بالموقع."}

    headers = {k.lower(): v for k, v in resp.headers.items()}
    is_https = resp.url.startswith("https://")
    items = []
    earned = 0

    for h in SECURITY_HEADERS:
        val = headers.get(h["name"].lower())
        present = bool(val)
        if present:
            earned += h["weight"]
        items.append({
            "name": h["name"],
            "present": present,
            "value": val if present else None,
            "why": h["why"],
        })

    return {
        "ok": True,
        "items": items,
        "present": sum(i["present"] for i in items),
        "total": len(items),
        "https": is_https,
        "score": earned,
        "max": 60,
    }


def run_audit(raw_target):
    """الدالة الرئيسية التي تجمع الفحصين وتحسب التقييم النهائي من 100."""
    domain = extract_domain(raw_target)
    ip = resolve_public_ip(domain)

    ports = scan_ports(ip)
    headers = check_headers(domain)

    if ports.get("ok") and headers.get("ok"):
        total_score = ports["score"] + headers["score"]
    elif headers.get("ok"):
        total_score = round(headers["score"] * 100 / 60)
    elif ports.get("ok"):
        total_score = min(ports["score"], 40)
    else:
        total_score = 0

    if headers.get("ok") and not headers.get("https"):
        total_score = min(total_score, 65)

    if total_score >= 90:
        grade, label, level = "A", "ممتاز", "good"
    elif total_score >= 75:
        grade, label, level = "B", "جيد", "good"
    elif total_score >= 60:
        grade, label, level = "C", "متوسط", "warn"
    elif total_score >= 40:
        grade, label, level = "D", "ضعيف", "bad"
    else:
        grade, label, level = "F", "حرج", "bad"

    return {
        "domain": domain,
        "ip": ip,
        "score": {
            "value": total_score,
            "grade": grade,
            "label": label,
            "level": level,
            "partial": not (ports.get("ok") and headers.get("ok")),
        },
        "ports": ports,
        "headers": headers,
    }
