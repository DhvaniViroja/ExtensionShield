from flask import Flask, render_template, request, send_file
import os
import zipfile
import io
import re
import requests
from io import BytesIO
from fpdf import FPDF

from analyzer.manifest_analyzer import analyze_manifest
from analyzer.risk_calculator import calculate_risk
from analyzer.js_analyzer import analyze_js

app = Flask(__name__)

UPLOAD_FOLDER = "uploads"
EXTRACT_FOLDER = "extracted"

os.makedirs(UPLOAD_FOLDER, exist_ok=True)
os.makedirs(EXTRACT_FOLDER, exist_ok=True)

last_scan = {}

# =========================
# HOME PAGE
# =========================
@app.route('/')
def home():
    return render_template("index.html")


# =========================
# EXTRACT EXTENSION ID
# =========================
def extract_extension_id(url):
    match = re.search(r'/detail/.+/([a-z]{32})', url)
    if match:
        return match.group(1)
    return None


# =========================
# URL SCAN
# =========================
@app.route('/scan-url', methods=['POST'])
def scan_url():

    global last_scan

    extension_url = request.form['extension_url']
    extension_id = extract_extension_id(extension_url)

    if not extension_id:
        return "Invalid Chrome Web Store URL"

    download_url = (
        "https://clients2.google.com/service/update2/crx?"
        "response=redirect"
        "&prodversion=131.0"
        "&acceptformat=crx2,crx3"
        "&x=id%3D" + extension_id + "%26uc"
    )

    zip_path = os.path.join(UPLOAD_FOLDER, extension_id + ".zip")

    response = requests.get(download_url)

    with open(zip_path, "wb") as f:
        f.write(response.content)

    extract_path = os.path.join(EXTRACT_FOLDER, extension_id)

    try:
        with zipfile.ZipFile(zip_path, 'r') as zip_ref:
            zip_ref.extractall(extract_path)
    except:
        return "Failed to extract extension (CRX3 may be protected)"

    analysis = analyze_manifest(extract_path)
    risk = calculate_risk(analysis["risky_permissions"])
    js_findings = analyze_js(extract_path)

    last_scan = {
        "name": analysis["name"],
        "permissions": analysis["permissions"],
        "risky": analysis["risky_permissions"],
        "risk_score": risk["score"],
        "risk_level": risk["level"],
        "js_findings": js_findings
    }

    return render_template(
        "result.html",
        name=analysis["name"],
        permissions=analysis["permissions"],
        risky=analysis["risky_permissions"],
        descriptions=analysis["descriptions"],
        risk_score=risk["score"],
        risk_level=risk["level"],
        js_findings=js_findings
    )


# =========================
# ZIP UPLOAD SCAN
# =========================
@app.route('/upload', methods=['POST'])
def upload():

    global last_scan

    file = request.files['extension']

    zip_path = os.path.join(UPLOAD_FOLDER, file.filename)
    file.save(zip_path)

    extract_path = os.path.join(EXTRACT_FOLDER, file.filename[:-4])

    with zipfile.ZipFile(zip_path, 'r') as zip_ref:
        zip_ref.extractall(extract_path)

    analysis = analyze_manifest(extract_path)
    risk = calculate_risk(analysis["risky_permissions"])
    js_findings = analyze_js(extract_path)

    last_scan = {
        "name": analysis["name"],
        "permissions": analysis["permissions"],
        "risky": analysis["risky_permissions"],
        "risk_score": risk["score"],
        "risk_level": risk["level"],
        "js_findings": js_findings
    }

    return render_template(
        "result.html",
        name=analysis["name"],
        permissions=analysis["permissions"],
        risky=analysis["risky_permissions"],
        descriptions=analysis["descriptions"],
        risk_score=risk["score"],
        risk_level=risk["level"],
        js_findings=js_findings
    )


# =========================
# PDF REPORT (FIXED)
# =========================
@app.route('/download-report')
def download_report():

    global last_scan

    pdf = FPDF()
    pdf.add_page()

    pdf.set_font("Helvetica", "B", 18)
    pdf.cell(0, 10, "ExtensionShield Security Report", ln=True, align="C")

    pdf.ln(10)

    pdf.set_font("Helvetica", "B", 12)
    pdf.cell(0, 10, f"Extension: {last_scan.get('name', 'Unknown')}", ln=True)
    pdf.cell(0, 10, f"Risk Level: {last_scan.get('risk_level', '')}", ln=True)
    pdf.cell(0, 10, f"Risk Score: {last_scan.get('risk_score', 0)}/100", ln=True)

    pdf.ln(10)

    pdf.cell(0, 10, "Risky Permissions:", ln=True)
    pdf.set_font("Helvetica", size=11)

    for permission in last_scan.get("risky", []):
        pdf.cell(0, 8, f"- {permission}", ln=True)

    pdf.ln(8)

    pdf.set_font("Helvetica", "B", 12)
    pdf.cell(0, 10, "Suspicious JS Findings:", ln=True)

    pdf.set_font("Helvetica", size=11)

    js = last_scan.get("js_findings", [])

    if js:
        for item in js:
            pdf.cell(0, 8, f"File: {item['file']}", ln=True)
            pdf.cell(0, 8, f"Keywords: {', '.join(item['keywords'])}", ln=True)
    else:
        pdf.cell(0, 8, "No suspicious JavaScript found.", ln=True)

    # =========================
    # FIX FOR PDF ERROR
    # =========================
    pdf_output = pdf.output(dest='S')

    if isinstance(pdf_output, str):
        pdf_bytes = pdf_output.encode('latin-1')
    else:
        pdf_bytes = pdf_output

    return send_file(
        BytesIO(pdf_bytes),
        mimetype='application/pdf',
        as_attachment=True,
        download_name='ExtensionShield_Report.pdf'
    )


# =========================
# RUN APP
# =========================
if __name__ == '__main__':
    app.run(debug=True)