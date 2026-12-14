from fastapi import FastAPI, Request, Form, Cookie
from fastapi.responses import HTMLResponse, RedirectResponse, Response
from fastapi.templating import Jinja2Templates
from fastapi.staticfiles import StaticFiles
from itsdangerous import URLSafeTimedSerializer, BadSignature, SignatureExpired
from io import BytesIO
from datetime import datetime, timezone
from html import escape
from urllib.parse import urlparse

from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER, TA_LEFT
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import mm
from reportlab.platypus import (
    SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle,
    KeepTogether, PageBreak
)

import os
from dotenv import load_dotenv

# Load environment variables first
load_dotenv()

from utils.brand_check import check_brand_impersonation, KNOWN_BRANDS as KNOWN_BRANDS_MAP
from utils.url_features import extract_features, get_feature_reasons
from services.threat_intel import check_virustotal, check_domain_age, follow_redirects
from urllib.parse import urlparse
import tldextract
import bcrypt

from routers import fraud, vulnerability, hardware, link_scan, unified_scan
from services.ml_model import predict
from services.unified_scan_service import run_unified_scan
from database.db import init_db, create_user, get_user

app = FastAPI(title="CyberThreat Shield")

SECRET_KEY = os.environ.get("SECRET_KEY", "change-this-in-production")

serializer = URLSafeTimedSerializer(SECRET_KEY)
report_token_serializer = URLSafeTimedSerializer(SECRET_KEY, salt="unified-scan-report")

init_db()

app.mount("/static", StaticFiles(directory="../frontend"), name="static")
templates = Jinja2Templates(directory="../frontend")

app.include_router(fraud.router, prefix="/fraud", tags=["Fraud Detection"])
app.include_router(vulnerability.router, prefix="/vuln", tags=["Vulnerability Scanner"])
app.include_router(hardware.router, prefix="/hardware", tags=["Hardware Scanner"])
app.include_router(link_scan.router, prefix="/link-scan", tags=["Link Scanner"])
app.include_router(unified_scan.router, prefix="/unified-scan", tags=["Unified Scanner"])

TRUSTED_BRANDS = {
    "google", "youtube", "amazon", "facebook", "instagram",
    "twitter", "x", "microsoft", "apple", "netflix", "github",
    "wikipedia", "linkedin", "reddit", "stackoverflow", "whatsapp",
    "telegram", "dropbox", "zoom", "slack", "spotify", "adobe",
    "paypal", "ebay", "yahoo", "bing", "twitch", "pinterest",
    "flipkart", "myntra", "zomato", "swiggy", "paytm", "naukri",
    "indiamart", "makemytrip", "irctc", "sbi", "hdfcbank", "icicibank",
    "axisbank", "kotak", "npci", "upi", "bhim"
}

TRUSTED_TLDS = ["edu", "gov", "ac", "edu.in", "ac.in", "gov.in", "edu.au", "ac.uk", "mil"]


def is_trusted_url(url: str) -> bool:
    try:
        ext = tldextract.extract(url)
        if ext.domain.lower() in TRUSTED_BRANDS:
            return True
        full_domain = ext.registered_domain.lower()
        if any(full_domain.endswith(t) for t in TRUSTED_TLDS):
            return True
    except:
        pass
    return False


def create_session(email: str):
    return serializer.dumps(email)


def verify_session(token: str):
    try:
        email = serializer.loads(token, max_age=86400)
        return email
    except (BadSignature, SignatureExpired):
        return None


@app.get("/", response_class=HTMLResponse)
def login_page(request: Request):
    return templates.TemplateResponse(request, "login.html", {"error": None})


@app.get("/register", response_class=HTMLResponse)
def register_page(request: Request):
    return templates.TemplateResponse(request, "register.html", {"error": None})


@app.post("/register")
def register(
    request: Request,
    name: str = Form(...),
    email: str = Form(...),
    password: str = Form(...)
):
    success = create_user(name, email, password)
    if not success:
        return templates.TemplateResponse(request, "register.html", {
            "error": "Email already registered. Please login."
        })
    return RedirectResponse(url="/", status_code=303)


@app.post("/login")
def login(
    request: Request,
    email: str = Form(...),
    password: str = Form(...)
):
    user = get_user(email)
    if user and bcrypt.checkpw(password.encode("utf-8"), user["password"].encode("utf-8")):
        token = create_session(email)
        response = RedirectResponse(url="/home", status_code=303)
        response.set_cookie(key="session", value=token, httponly=True, samesite="lax")
        return response
    return templates.TemplateResponse(request, "login.html", {
        "error": "Invalid email or password."
    })


@app.get("/logout")
def logout():
    response = RedirectResponse(url="/", status_code=303)
    response.delete_cookie("session")
    return response


@app.get("/home", response_class=HTMLResponse)
def home(request: Request, session: str = Cookie(default=None)):
    if not session or not verify_session(session):
        return RedirectResponse(url="/", status_code=303)
    return templates.TemplateResponse(request, "home.html")


@app.get("/unified-scanner", response_class=HTMLResponse)
def unified_scanner_page(request: Request, session: str = Cookie(default=None)):
    if not session or not verify_session(session):
        return RedirectResponse(url="/", status_code=303)
    return templates.TemplateResponse(request, "unified_scanner.html")


@app.post("/unified-scan-results", response_class=HTMLResponse)
def unified_scan_results(
    request: Request,
    url: str = Form(...),
    session: str = Cookie(default=None),
):
    if not session or not verify_session(session):
        return RedirectResponse(url="/", status_code=303)

    try:
        report = run_unified_scan(url)
        report_token = report_token_serializer.dumps(report)
        return templates.TemplateResponse(
            request,
            "unified_scan_results.html",
            {"report": report, "report_token": report_token, "error": None},
        )
    except ValueError as exc:
        return templates.TemplateResponse(
            request,
            "unified_scan_results.html",
            {"report": None, "error": str(exc)},
            status_code=400,
        )
    except Exception as exc:
        return templates.TemplateResponse(
            request,
            "unified_scan_results.html",
            {
                "report": None,
                "error": f"The unified scan could not be completed: {exc}",
            },
            status_code=500,
        )



def _build_unified_scan_pdf(report: dict) -> bytes:
    """Build a downloadable PDF containing the complete unified scan report."""
    buffer = BytesIO()
    document = SimpleDocTemplate(
        buffer,
        pagesize=A4,
        rightMargin=17 * mm,
        leftMargin=17 * mm,
        topMargin=23 * mm,
        bottomMargin=19 * mm,
        title="Cyber Threatshield - Unified Scan Report",
        author="Cyber Threatshield",
    )

    base = getSampleStyleSheet()
    styles = {
        "title": ParagraphStyle(
            "ReportTitle", parent=base["Title"], fontName="Helvetica-Bold",
            fontSize=21, leading=26, textColor=colors.HexColor("#10264a"),
            alignment=TA_LEFT, spaceAfter=5 * mm,
        ),
        "subtitle": ParagraphStyle(
            "ReportSubtitle", parent=base["Normal"], fontSize=9,
            textColor=colors.HexColor("#52627a"), leading=13, spaceAfter=4 * mm,
        ),
        "section": ParagraphStyle(
            "SectionHeading", parent=base["Heading2"], fontName="Helvetica-Bold",
            fontSize=13, leading=17, textColor=colors.HexColor("#087f8c"),
            spaceBefore=5 * mm, spaceAfter=2.5 * mm, keepWithNext=True,
        ),
        "subsection": ParagraphStyle(
            "SubsectionHeading", parent=base["Heading3"], fontName="Helvetica-Bold",
            fontSize=10, leading=13, textColor=colors.HexColor("#243b5a"),
            spaceBefore=3 * mm, spaceAfter=1.5 * mm, keepWithNext=True,
        ),
        "body": ParagraphStyle(
            "ReportBody", parent=base["BodyText"], fontName="Helvetica",
            fontSize=8.5, leading=12, textColor=colors.HexColor("#263445"),
            spaceAfter=1.5 * mm, splitLongWords=True,
        ),
        "small": ParagraphStyle(
            "ReportSmall", parent=base["BodyText"], fontSize=7.5,
            leading=10, textColor=colors.HexColor("#52627a"),
        ),
        "label": ParagraphStyle(
            "ReportLabel", parent=base["BodyText"], fontName="Helvetica-Bold",
            fontSize=8, leading=11, textColor=colors.HexColor("#243b5a"),
        ),
        "bullet": ParagraphStyle(
            "ReportBullet", parent=base["BodyText"], fontSize=8.2,
            leading=11, leftIndent=10, firstLineIndent=-7,
            textColor=colors.HexColor("#263445"), spaceAfter=1 * mm,
        ),
    }

    def safe_text(value) -> str:
        text = str(value)
        return escape(text).replace("\n", "<br/>")

    def humanize(key) -> str:
        return str(key).replace("_", " ").strip().title()

    story = [
        Paragraph("Cyber Threatshield", styles["title"]),
        Paragraph("Unified Website Security Scan Report", styles["subtitle"]),
    ]

    scanned_url = report.get("url", "Not available")
    overall = report.get("overall_status", "Not available")
    generated_at = datetime.now(timezone.utc).strftime("%d %b %Y, %H:%M UTC")

    summary_rows = [
        [Paragraph("SCANNED WEBSITE", styles["label"]), Paragraph(safe_text(scanned_url), styles["body"])],
        [Paragraph("OVERALL ASSESSMENT", styles["label"]), Paragraph(safe_text(overall), styles["body"])],
        [Paragraph("REPORT GENERATED", styles["label"]), Paragraph(generated_at, styles["body"])],
    ]
    summary = Table(summary_rows, colWidths=[43 * mm, 130 * mm], hAlign="LEFT")
    summary.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor("#f1f6fb")),
        ("BOX", (0, 0), (-1, -1), 0.6, colors.HexColor("#cbd8e6")),
        ("INNERGRID", (0, 0), (-1, -1), 0.35, colors.HexColor("#d8e2ec")),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("LEFTPADDING", (0, 0), (-1, -1), 8),
        ("RIGHTPADDING", (0, 0), (-1, -1), 8),
        ("TOPPADDING", (0, 0), (-1, -1), 7),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 7),
    ]))
    story.extend([summary, Spacer(1, 4 * mm)])

    def add_value(value, depth=0):
        """Append nested dictionaries/lists without dropping report fields."""
        if value is None or value == "":
            return
        if depth > 12:
            story.append(Paragraph(safe_text(value), styles["body"]))
            return

        if isinstance(value, dict):
            rows = []
            for key, item in value.items():
                if item is None or item == "":
                    continue
                if isinstance(item, (dict, list, tuple)):
                    if rows:
                        table = Table(rows, colWidths=[43 * mm, 130 * mm], hAlign="LEFT")
                        table.setStyle(TableStyle([
                            ("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#f1f6fb")),
                            ("GRID", (0, 0), (-1, -1), 0.3, colors.HexColor("#d8e2ec")),
                            ("VALIGN", (0, 0), (-1, -1), "TOP"),
                            ("LEFTPADDING", (0, 0), (-1, -1), 6),
                            ("RIGHTPADDING", (0, 0), (-1, -1), 6),
                            ("TOPPADDING", (0, 0), (-1, -1), 5),
                            ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
                        ]))
                        story.append(table)
                        story.append(Spacer(1, 2 * mm))
                        rows = []
                    story.append(Paragraph(safe_text(humanize(key)), styles["subsection"]))
                    add_value(item, depth + 1)
                else:
                    rows.append([
                        Paragraph(safe_text(humanize(key)), styles["label"]),
                        Paragraph(safe_text(item), styles["body"]),
                    ])
            if rows:
                table = Table(rows, colWidths=[43 * mm, 130 * mm], hAlign="LEFT", repeatRows=0)
                table.setStyle(TableStyle([
                    ("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#f1f6fb")),
                    ("GRID", (0, 0), (-1, -1), 0.3, colors.HexColor("#d8e2ec")),
                    ("VALIGN", (0, 0), (-1, -1), "TOP"),
                    ("LEFTPADDING", (0, 0), (-1, -1), 6),
                    ("RIGHTPADDING", (0, 0), (-1, -1), 6),
                    ("TOPPADDING", (0, 0), (-1, -1), 5),
                    ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
                ]))
                story.append(table)
                story.append(Spacer(1, 2 * mm))
        elif isinstance(value, (list, tuple)):
            if not value:
                story.append(Paragraph("No entries reported.", styles["small"]))
                return
            for index, item in enumerate(value, start=1):
                if isinstance(item, (dict, list, tuple)):
                    story.append(Paragraph(f"Item {index}", styles["subsection"]))
                    add_value(item, depth + 1)
                else:
                    story.append(Paragraph("&#8226; " + safe_text(item), styles["bullet"]))
        else:
            story.append(Paragraph(safe_text(value), styles["body"]))

    module_labels = {
        "phishing_detection": "Phishing Detection",
        "link_scanner": "Link Scanner",
        "vulnerability_detection": "Vulnerability Detection",
    }
    modules = report.get("modules") or {}
    for module_key, module_label in module_labels.items():
        story.append(Paragraph(module_label, styles["section"]))
        module_result = modules.get(module_key)
        if module_result:
            add_value(module_result)
        else:
            story.append(Paragraph("No result was returned by this module.", styles["body"]))

    # Include any additional module data if the service adds modules later.
    for module_key, module_result in modules.items():
        if module_key not in module_labels:
            story.append(Paragraph(humanize(module_key), styles["section"]))
            add_value(module_result)

    if report.get("disclaimer"):
        story.extend([
            Spacer(1, 4 * mm),
            Paragraph("Important note", styles["subsection"]),
            Paragraph(safe_text(report["disclaimer"]), styles["small"]),
        ])

    def add_page_chrome(canvas, doc):
        canvas.saveState()
        width, height = A4
        canvas.setStrokeColor(colors.HexColor("#d8e2ec"))
        canvas.setLineWidth(0.5)
        canvas.line(17 * mm, height - 15 * mm, width - 17 * mm, height - 15 * mm)
        canvas.setFont("Helvetica", 7)
        canvas.setFillColor(colors.HexColor("#64748b"))
        canvas.drawString(17 * mm, 10 * mm, "Cyber Threatshield | Automated security assessment")
        canvas.drawRightString(width - 17 * mm, 10 * mm, f"Page {doc.page}")
        canvas.restoreState()

    document.build(story, onFirstPage=add_page_chrome, onLaterPages=add_page_chrome)
    return buffer.getvalue()


@app.post("/unified-scan-report")
def download_unified_scan_report(
    report_token: str = Form(...),
    session: str = Cookie(default=None),
):
    if not session or not verify_session(session):
        return RedirectResponse(url="/", status_code=303)

    try:
        report = report_token_serializer.loads(report_token, max_age=1800)
    except SignatureExpired:
        return Response(
            content="This scan report has expired. Run the scan again to generate a new report.",
            status_code=410,
            media_type="text/plain",
        )
    except BadSignature:
        return Response(
            content="Invalid scan report token.",
            status_code=400,
            media_type="text/plain",
        )

    pdf_bytes = _build_unified_scan_pdf(report)
    hostname = urlparse(report.get("url", "")).hostname or "website"
    safe_hostname = "".join(ch for ch in hostname if ch.isalnum() or ch in ".-") or "website"
    filename = f"cyber_threatshield_report_{safe_hostname}.pdf"
    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


@app.get("/scanner", response_class=HTMLResponse)
def scanner(request: Request, session: str = Cookie(default=None)):
    if not session or not verify_session(session):
        return RedirectResponse(url="/", status_code=303)
    return templates.TemplateResponse(request, "detection.html")


@app.post("/scan", response_class=HTMLResponse)
def scan(request: Request, url: str = Form(...), session: str = Cookie(default=None)):
    if not session or not verify_session(session):
        return RedirectResponse(url="/", status_code=303)
    try:
        full_url = url if url.startswith("http") else "https://" + url
        parsed = urlparse(full_url)
        domain = parsed.netloc.lower()

        # Trusted brand/institution bypass
        if is_trusted_url(full_url):
            reasons = get_feature_reasons(full_url)
            return templates.TemplateResponse(request, "detection.html", {
                "url": url,
                "prediction": "Legitimate",
                "confidence": 0.99,
                "warning": None,
                "reasons": reasons
            })

        # --- Threat Intel Checks ---
        vt_result = check_virustotal(full_url)
        domain_age = check_domain_age(domain)
        redirect_result = follow_redirects(full_url)

        # Build extra reasons from threat intel
        threat_reasons = []

        # VirusTotal
        if vt_result.get("available") and vt_result.get("flagged"):
            threat_reasons.append({
                "flag": "danger",
                "text": f"VirusTotal: flagged by {vt_result['malicious']} engines as malicious, {vt_result['suspicious']} as suspicious (out of {vt_result['total']})"
            })
        elif vt_result.get("available") and not vt_result.get("flagged"):
            threat_reasons.append({
                "flag": "safe",
                "text": f"VirusTotal: not flagged by any engine (out of {vt_result.get('total', 0)})"
            })

        # Domain age
        if domain_age.get("available") and domain_age.get("is_new") and result == "Legitimate":
            confidence = max(confidence, 0.70)

        # Redirect chain
        if redirect_result.get("available"):
            if redirect_result.get("suspicious"):
                threat_reasons.append({
                    "flag": "danger",
                    "text": f"URL redirects to a different domain: {redirect_result['final_url']}"
                })
            elif redirect_result.get("redirected"):
                threat_reasons.append({
                    "flag": "warning",
                    "text": f"URL redirects {redirect_result['hops']} time(s) — final destination: {redirect_result['final_url']}"
                })

        # --- ML + Brand Check ---
        is_impersonating, brand = check_brand_impersonation(full_url)
        features = extract_features(full_url)
        prediction, confidence = predict(features)
        result = "Phishing" if prediction == 0 else "Legitimate"

        warning = None
        if is_impersonating:
            result = "Phishing"
            confidence = max(confidence, 0.90)
            warning = f"Warning: This URL contains '{brand}' but is not the official {KNOWN_BRANDS_MAP.get(brand, brand)} domain."

        # Force phishing if VT flagged it
        if vt_result.get("available") and vt_result.get("flagged"):
            result = "Phishing"
            confidence = max(confidence, 0.95)

        # Force phishing if domain is very new + other red flags
        if domain_age.get("available") and domain_age.get("is_new") and result == "Legitimate":
            confidence = max(confidence, 0.70)

        reasons = get_feature_reasons(full_url)

        if is_impersonating:
            reasons.insert(0, {
                "flag": "danger",
                "text": f"Domain impersonates '{brand}' — not the official {KNOWN_BRANDS_MAP.get(brand, brand)} domain"
            })

        # Prepend threat intel reasons
        reasons = threat_reasons + reasons

        # Count red flags
        red_flags = sum(1 for r in reasons if r["flag"] == "danger")
        path = parsed.path.lower()

        suspicious_paths = [
            ".php", "support", "login", "verify", "secure",
            "update", "account", "banking", "confirm", "signin"
        ]
        path_flags = sum(1 for p in suspicious_paths if p in path)

        if result == "Legitimate":
            if red_flags >= 3:
                result = "Phishing"
                confidence = max(confidence, 0.80)
                warning = (warning or "") + " Multiple risk factors detected by analysis."
            elif red_flags >= 2 and path_flags >= 1:
                result = "Phishing"
                confidence = max(confidence, 0.75)
                warning = (warning or "") + " Suspicious URL pattern combined with risk factors detected."

        return templates.TemplateResponse(request, "detection.html", {
            "url": url,
            "prediction": result,
            "confidence": round(float(confidence), 4),
            "warning": warning,
            "reasons": reasons
        })
    except ValueError as e:
        return templates.TemplateResponse(request, "detection.html", {
            "error": str(e)
        })


@app.get("/vuln", response_class=HTMLResponse)
def vuln_page(request: Request, session: str = Cookie(default=None)):
    if not session or not verify_session(session):
        return RedirectResponse(url="/", status_code=303)
    return templates.TemplateResponse(request, "vulnerability.html")

@app.get("/hardware", response_class=HTMLResponse)
def hardware_page(request: Request, session: str = Cookie(default=None)):
    if not session or not verify_session(session):
        return RedirectResponse(url="/", status_code=303)
    return templates.TemplateResponse(request, "hardware.html")

@app.get("/link_scanner", response_class=HTMLResponse)
def link_scanner_page(request: Request, session: str = Cookie(default=None)):
    if not session or not verify_session(session):
        return RedirectResponse(url="/", status_code=303)

    return templates.TemplateResponse(request, "link_scanner.html")
