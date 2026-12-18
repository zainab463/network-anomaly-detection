"""
weekly_report.py
Rapport hebdomadaire réseau
Génère un PDF complet et l'envoie par mail chaque lundi à 8h

Table logs colonnes :
  id, raw_log_id, timestamp, device, device_type, vendor,
  event, event_type, interface, status, protocol, severity (integer),
  src_ip, dst_ip, analyzed, is_anomaly, created_at, device_ip, anomaly_score

Table raw_logs colonnes :
  id, timestamp, raw_message, processed
"""

import psycopg2
import smtplib
import schedule
import time
import os
import requests
from datetime import datetime, timedelta
from io import BytesIO
from email.mime.multipart import MIMEMultipart
from email.mime.base import MIMEBase
from email.mime.text import MIMEText
from email import encoders

from reportlab.lib.pagesizes import A4, landscape
from reportlab.platypus import (
    SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle,
    PageBreak, Image, HRFlowable
)
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib import colors
from reportlab.lib.units import cm
from reportlab.lib.enums import TA_CENTER

# ─────────────────────────────────────────────
#  CONFIGURATION
# ─────────────────────────────────────────────
DB_CONFIG = {
    "host":     "localhost",
    "port":     5432,
    "dbname":   "network_monitoring",
    "user":     "grafana_reader",
    "password": os.environ.get("GRAFANA_DB_PASSWORD", "change_me"),
}

SMTP_CONFIG = {
    "host":     "smtp.gmail.com",
    "port":     587,
    "user":     os.environ.get("SMTP_USER", "sender@example.com"),
    "password": os.environ.get("SMTP_PASSWORD", ""),   # Gmail app password, set as environment variable
    "from":     os.environ.get("SMTP_USER", "sender@example.com"),
    "to":       os.environ.get("SMTP_TO", "admin@example.com"),
}

GRAFANA_CONFIG = {
    "url":           "http://localhost:3000",
    "token":         "",   # Laisser vide si non configuré
    "dashboard_uid": "",   # UID dans l'URL Grafana
    "panels": [],          # ex: [{"id": 1, "title": "Timeline"}]
}

RAPPORT_DIR = os.path.dirname(os.path.abspath(__file__))
# ─────────────────────────────────────────────


def get_db_connection():
    return psycopg2.connect(**DB_CONFIG)


def fetch_stats(conn, since: datetime, until: datetime):
    stats = {}
    cur = conn.cursor()

    # Total logs
    cur.execute(
        "SELECT COUNT(*) FROM logs WHERE created_at BETWEEN %s AND %s",
        (since, until)
    )
    stats["total_logs"] = cur.fetchone()[0]

    # Total anomalies
    cur.execute(
        "SELECT COUNT(*) FROM logs WHERE is_anomaly = TRUE AND created_at BETWEEN %s AND %s",
        (since, until)
    )
    stats["total_anomalies"] = cur.fetchone()[0]

    # Taux anomalie
    stats["taux"] = (
        round(100.0 * stats["total_anomalies"] / stats["total_logs"], 2)
        if stats["total_logs"] > 0 else 0.0
    )

    # Nombre d'équipements actifs
    cur.execute(
        "SELECT COUNT(DISTINCT device) FROM logs WHERE created_at BETWEEN %s AND %s",
        (since, until)
    )
    stats["nb_equipements"] = cur.fetchone()[0]

    # Score anomalie moyen
    cur.execute(
        "SELECT ROUND(AVG(anomaly_score)::numeric, 4) FROM logs "
        "WHERE analyzed = TRUE AND created_at BETWEEN %s AND %s",
        (since, until)
    )
    result = cur.fetchone()[0]
    stats["score_moyen"] = float(result) if result else 0.0

    # Top équipements par anomalies
    cur.execute("""
        SELECT device, COUNT(*) AS nb
        FROM logs
        WHERE is_anomaly = TRUE AND created_at BETWEEN %s AND %s
        GROUP BY device
        ORDER BY nb DESC
        LIMIT 10
    """, (since, until))
    stats["top_equipements"] = cur.fetchall()

    # Stats par vendor
    cur.execute("""
        SELECT vendor,
               COUNT(*) AS total,
               COUNT(*) FILTER (WHERE is_anomaly = TRUE) AS anomalies
        FROM logs
        WHERE created_at BETWEEN %s AND %s
        GROUP BY vendor
        ORDER BY anomalies DESC
    """, (since, until))
    stats["par_vendor"] = cur.fetchall()

    # Stats par device_type
    cur.execute("""
        SELECT device_type,
               COUNT(*) AS total,
               COUNT(*) FILTER (WHERE is_anomaly = TRUE) AS anomalies
        FROM logs
        WHERE created_at BETWEEN %s AND %s
        GROUP BY device_type
        ORDER BY anomalies DESC
    """, (since, until))
    stats["par_device_type"] = cur.fetchall()

    # Stats par severity (integer 0-7)
    cur.execute("""
        SELECT severity,
               COUNT(*) AS total,
               COUNT(*) FILTER (WHERE is_anomaly = TRUE) AS anomalies
        FROM logs
        WHERE created_at BETWEEN %s AND %s
        GROUP BY severity
        ORDER BY severity ASC
    """, (since, until))
    stats["par_severity"] = cur.fetchall()

    # Stats par event_type
    cur.execute("""
        SELECT event_type,
               COUNT(*) AS total,
               COUNT(*) FILTER (WHERE is_anomaly = TRUE) AS anomalies
        FROM logs
        WHERE created_at BETWEEN %s AND %s
        GROUP BY event_type
        ORDER BY anomalies DESC
        LIMIT 15
    """, (since, until))
    stats["par_event_type"] = cur.fetchall()

    # Stats par status
    cur.execute("""
        SELECT status, COUNT(*) AS total
        FROM logs
        WHERE created_at BETWEEN %s AND %s AND status IS NOT NULL
        GROUP BY status
        ORDER BY total DESC
        LIMIT 10
    """, (since, until))
    stats["par_status"] = cur.fetchall()

    # Anomalies par jour
    cur.execute("""
        SELECT DATE(created_at) AS jour, COUNT(*) AS nb
        FROM logs
        WHERE is_anomaly = TRUE AND created_at BETWEEN %s AND %s
        GROUP BY jour
        ORDER BY jour
    """, (since, until))
    stats["anomalies_par_jour"] = cur.fetchall()

    # Dernières 20 anomalies
    cur.execute("""
        SELECT timestamp, device, vendor, event_type, interface,
               severity, anomaly_score, event
        FROM logs
        WHERE is_anomaly = TRUE AND created_at BETWEEN %s AND %s
        ORDER BY timestamp DESC
        LIMIT 20
    """, (since, until))
    stats["dernieres_anomalies"] = cur.fetchall()

    # Total raw_logs
    cur.execute(
        "SELECT COUNT(*) FROM raw_logs WHERE timestamp BETWEEN %s AND %s",
        (since, until)
    )
    stats["total_raw"] = cur.fetchone()[0]

    cur.close()
    return stats


def severity_label(sev):
    mapping = {
        0: "Emergency", 1: "Alert", 2: "Critical",
        3: "Error", 4: "Warning", 5: "Notice",
        6: "Info", 7: "Debug"
    }
    if sev is None:
        return "?"
    return mapping.get(int(sev), str(sev))


def capture_grafana_panel(panel_id, since, until):
    if not GRAFANA_CONFIG["token"] or not GRAFANA_CONFIG["dashboard_uid"]:
        return None
    try:
        from_ts = int(since.timestamp() * 1000)
        to_ts   = int(until.timestamp() * 1000)
        url = (
            f"{GRAFANA_CONFIG['url']}/render/d-solo/"
            f"{GRAFANA_CONFIG['dashboard_uid']}/"
            f"?orgId=1&panelId={panel_id}&width=900&height=350"
            f"&from={from_ts}&to={to_ts}"
        )
        r = requests.get(url,
                         headers={"Authorization": f"Bearer {GRAFANA_CONFIG['token']}"},
                         timeout=30)
        if r.status_code == 200:
            return BytesIO(r.content)
    except Exception as e:
        print(f"[WARN] Capture panel {panel_id} : {e}")
    return None


def build_styles():
    styles = getSampleStyleSheet()
    return {
        "titre": ParagraphStyle("titre", parent=styles["Title"],
                                fontSize=20, textColor=colors.HexColor("#1a3a5c"),
                                spaceAfter=6, alignment=TA_CENTER),
        "sous_titre": ParagraphStyle("sous_titre", parent=styles["Normal"],
                                     fontSize=11, textColor=colors.HexColor("#555555"),
                                     spaceAfter=4, alignment=TA_CENTER),
        "section": ParagraphStyle("section", parent=styles["Heading1"],
                                  fontSize=13, textColor=colors.HexColor("#1a3a5c"),
                                  spaceBefore=14, spaceAfter=6),
        "normal": styles["Normal"],
        "small": ParagraphStyle("small", parent=styles["Normal"],
                                fontSize=8, textColor=colors.HexColor("#333333")),
    }


def make_table(data, col_widths, header_color=None, font_size=8):
    if header_color is None:
        header_color = colors.HexColor("#1a3a5c")
    t = Table(data, colWidths=col_widths)
    t.setStyle(TableStyle([
        ("BACKGROUND",     (0, 0), (-1, 0),  header_color),
        ("TEXTCOLOR",      (0, 0), (-1, 0),  colors.white),
        ("FONTNAME",       (0, 0), (-1, 0),  "Helvetica-Bold"),
        ("FONTSIZE",       (0, 0), (-1, -1), font_size),
        ("ALIGN",          (0, 0), (-1, -1), "CENTER"),
        ("VALIGN",         (0, 0), (-1, -1), "MIDDLE"),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1),
            [colors.HexColor("#f0f4f8"), colors.white]),
        ("GRID",           (0, 0), (-1, -1), 0.4, colors.HexColor("#cccccc")),
        ("TOPPADDING",     (0, 0), (-1, -1), 4),
        ("BOTTOMPADDING",  (0, 0), (-1, -1), 4),
    ]))
    return t


def generate_pdf(stats: dict, since: datetime, until: datetime) -> str:
    filename = os.path.join(
        RAPPORT_DIR,
        f"rapport_reseau_{since.strftime('%Y%m%d')}_{until.strftime('%Y%m%d')}.pdf"
    )
    doc = SimpleDocTemplate(filename, pagesize=landscape(A4),
                            leftMargin=1.5*cm, rightMargin=1.5*cm,
                            topMargin=1.5*cm,  bottomMargin=1.5*cm)
    S = build_styles()
    W = landscape(A4)[0] - 3*cm
    story = []

    # ── PAGE 1 : EN-TÊTE + RÉSUMÉ ──────────────────────────────────
    story.append(Spacer(1, 0.3*cm))
    story.append(Paragraph("RAPPORT HEBDOMADAIRE RÉSEAU", S["titre"]))
    story.append(Paragraph("Surveillance réseau intelligente", S["sous_titre"]))
    story.append(Paragraph(
        f"Période : {since.strftime('%d/%m/%Y')} → {until.strftime('%d/%m/%Y')} "
        f"| Généré le {datetime.now().strftime('%d/%m/%Y à %H:%M')}",
        S["sous_titre"]
    ))
    story.append(HRFlowable(width=W, thickness=2,
                             color=colors.HexColor("#1a3a5c"), spaceAfter=12))

    story.append(Paragraph("Résumé Global", S["section"]))
    resume = [
        ["Indicateur", "Valeur"],
        ["Total logs bruts reçus (raw_logs)",  str(stats["total_raw"])],
        ["Total logs analysés (logs)",          str(stats["total_logs"])],
        ["Total anomalies détectées",           str(stats["total_anomalies"])],
        ["Taux d'anomalie",                     f"{stats['taux']} %"],
        ["Équipements actifs",                  str(stats["nb_equipements"])],
        ["Score Isolation Forest moyen",        str(stats["score_moyen"])],
    ]
    story.append(make_table(resume, [W*0.6, W*0.4], font_size=9))
    story.append(Spacer(1, 0.5*cm))

    story.append(Paragraph("Anomalies par jour", S["section"]))
    if stats["anomalies_par_jour"]:
        jours = [["Date", "Anomalies"]]
        for jour, nb in stats["anomalies_par_jour"]:
            jours.append([str(jour), str(nb)])
        story.append(make_table(jours, [W*0.5, W*0.5],
                                colors.HexColor("#8b0000")))
    else:
        story.append(Paragraph("Aucune anomalie cette semaine.", S["normal"]))

    story.append(PageBreak())

    # ── PAGE 2 : ÉQUIPEMENTS + VENDOR + DEVICE TYPE ─────────────────
    story.append(Paragraph("Top équipements par anomalies", S["section"]))
    if stats["top_equipements"]:
        eq = [["Device", "Anomalies"]]
        for device, nb in stats["top_equipements"]:
            eq.append([device or "inconnu", str(nb)])
        story.append(make_table(eq, [W*0.6, W*0.4], colors.HexColor("#2c5f8a")))
    else:
        story.append(Paragraph("Aucune anomalie.", S["normal"]))

    story.append(Spacer(1, 0.4*cm))
    story.append(Paragraph("Stats par vendor", S["section"]))
    if stats["par_vendor"]:
        v = [["Vendor", "Total logs", "Anomalies"]]
        for vendor, total, anom in stats["par_vendor"]:
            v.append([vendor or "inconnu", str(total), str(anom)])
        story.append(make_table(v, [W*0.4, W*0.3, W*0.3], colors.HexColor("#2c5f8a")))

    story.append(Spacer(1, 0.4*cm))
    story.append(Paragraph("Stats par device_type", S["section"]))
    if stats["par_device_type"]:
        dt = [["Device Type", "Total logs", "Anomalies"]]
        for dtype, total, anom in stats["par_device_type"]:
            dt.append([dtype or "inconnu", str(total), str(anom)])
        story.append(make_table(dt, [W*0.4, W*0.3, W*0.3], colors.HexColor("#2c5f8a")))

    story.append(PageBreak())

    # ── PAGE 3 : SEVERITY + EVENT TYPE + STATUS ─────────────────────
    story.append(Paragraph("Stats par sévérité", S["section"]))
    if stats["par_severity"]:
        sv = [["Sév (num)", "Label", "Total logs", "Anomalies"]]
        for sev, total, anom in stats["par_severity"]:
            sv.append([str(sev), severity_label(sev), str(total), str(anom)])
        story.append(make_table(sv, [W*0.15, W*0.3, W*0.27, W*0.28],
                                colors.HexColor("#5a2d82")))

    story.append(Spacer(1, 0.4*cm))
    story.append(Paragraph("Stats par event_type", S["section"]))
    if stats["par_event_type"]:
        ev = [["Event Type", "Total", "Anomalies"]]
        for etype, total, anom in stats["par_event_type"]:
            ev.append([etype or "UNKNOWN", str(total), str(anom)])
        story.append(make_table(ev, [W*0.5, W*0.25, W*0.25],
                                colors.HexColor("#5a2d82")))

    story.append(Spacer(1, 0.4*cm))
    story.append(Paragraph("Stats par status", S["section"]))
    if stats["par_status"]:
        st = [["Status", "Total"]]
        for status, total in stats["par_status"]:
            st.append([status or "?", str(total)])
        story.append(make_table(st, [W*0.6, W*0.4], colors.HexColor("#5a2d82")))

    story.append(PageBreak())

    # ── PAGE 4 : DERNIÈRES ANOMALIES ───────────────────────────────
    story.append(Paragraph("Dernières anomalies détectées (20)", S["section"]))
    if stats["dernieres_anomalies"]:
        anom = [["Timestamp", "Device", "Vendor", "Event Type",
                 "Interface", "Sev", "Score", "Event"]]
        for row in stats["dernieres_anomalies"]:
            ts, device, vendor, event_type, interface, sev, score, event = row
            anom.append([
                str(ts)[:16] if ts else "-",
                device or "-",
                vendor or "-",
                event_type or "-",
                interface or "-",
                severity_label(sev),
                f"{score:.3f}" if score is not None else "-",
                (event or "-")[:35],
            ])
        col_w = [W*0.13, W*0.1, W*0.08, W*0.12,
                 W*0.09, W*0.08, W*0.07, W*0.33]
        story.append(make_table(anom, col_w,
                                colors.HexColor("#8b0000"), font_size=7))
    else:
        story.append(Paragraph("Aucune anomalie sur cette période.", S["normal"]))

    # ── PAGE 5 : PANELS GRAFANA ─────────────────────────────────────
    if GRAFANA_CONFIG["panels"] and GRAFANA_CONFIG["token"]:
        story.append(PageBreak())
        story.append(Paragraph("Visualisations Grafana", S["section"]))
        for panel in GRAFANA_CONFIG["panels"]:
            img_data = capture_grafana_panel(panel["id"], since, until)
            if img_data:
                story.append(Paragraph(panel["title"], S["normal"]))
                story.append(Spacer(1, 0.2*cm))
                story.append(Image(img_data, width=W, height=W * 0.38))
                story.append(Spacer(1, 0.4*cm))
            else:
                story.append(Paragraph(
                    f"[Panel '{panel['title']}' non disponible]", S["small"]))

    # ── PIED DE PAGE ────────────────────────────────────────────────
    story.append(Spacer(1, 0.5*cm))
    story.append(HRFlowable(width=W, thickness=1,
                             color=colors.HexColor("#cccccc")))
    story.append(Paragraph(
        "Rapport généré automatiquement — "
        "Système de Surveillance Réseau Intelligent",
        S["small"]
    ))

    doc.build(story)
    print(f"[OK] PDF généré : {filename}")
    return filename


def send_email(pdf_path: str, since: datetime, until: datetime):
    msg = MIMEMultipart()
    msg["From"]    = SMTP_CONFIG["from"]
    msg["To"]      = SMTP_CONFIG["to"]
    msg["Subject"] = (
        f"Rapport Réseau — "
        f"{since.strftime('%d/%m/%Y')} au {until.strftime('%d/%m/%Y')}"
    )
    corps = f"""Bonjour,

Veuillez trouver ci-joint le rapport hebdomadaire du système de surveillance réseau.

Période : {since.strftime('%d/%m/%Y')} -> {until.strftime('%d/%m/%Y')}


Cordialement,
Système de Surveillance Réseau
"""
    msg.attach(MIMEText(corps, "plain", "utf-8"))
    with open(pdf_path, "rb") as f:
        part = MIMEBase("application", "pdf")
        part.set_payload(f.read())
        encoders.encode_base64(part)
        part.add_header("Content-Disposition",
                        f'attachment; filename="{os.path.basename(pdf_path)}"')
        msg.attach(part)
    try:
        with smtplib.SMTP(SMTP_CONFIG["host"], SMTP_CONFIG["port"]) as s:
            s.ehlo()
            s.starttls()
            s.login(SMTP_CONFIG["user"], SMTP_CONFIG["password"])
            s.send_message(msg)
        print(f"[OK] Mail envoyé à {SMTP_CONFIG['to']}")
    except Exception as e:
        print(f"[ERREUR] Envoi mail : {e}")


def generer_et_envoyer():
    until = datetime.now()
    since = until - timedelta(days=7)
    print(f"\n[INFO] Génération rapport {since.date()} -> {until.date()}")
    try:
        conn = get_db_connection()
        stats = fetch_stats(conn, since, until)
        conn.close()
        pdf_path = generate_pdf(stats, since, until)
        send_email(pdf_path, since, until)
    except Exception as e:
        print(f"[ERREUR] {e}")


def main():
    print("=" * 55)
    print("  Rapport hebdomadaire réseau")
    print("  Planifié : chaque lundi à 08:00")
    print("=" * 55)
    schedule.every().monday.at("08:00").do(generer_et_envoyer)
    print("[INFO] Génération immédiate au démarrage...")
    generer_et_envoyer()
    print("[INFO] Scheduler actif — prochain envoi : lundi 08:00")
    while True:
        schedule.run_pending()
        time.sleep(60)


if __name__ == "__main__":
    main()