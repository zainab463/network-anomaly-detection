import sys
import os
import psycopg2
import smtplib
import time
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart
from datetime import datetime

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "scripts"))
from config_reader import ConfigReader

# Charger les credentials depuis db_config.ini
_config     = ConfigReader()
DB_CONFIG   = _config.get_db_config()
EMAIL_CONFIG = _config.get_email_config()

POLL_INTERVAL = 60

alerted_ids = set()

def is_hors_heures():
    now = datetime.now()
    return (
        now.hour < 8
        or now.hour >= 17
        or now.weekday() >= 5
    )

def get_anomalies():
    if not is_hors_heures():
        return [], False
    conn = psycopg2.connect(**DB_CONFIG)
    cur = conn.cursor()
    cur.execute("""
        SELECT id, device, event_type, created_at, anomaly_score
        FROM logs
        WHERE is_anomaly = TRUE
        AND created_at > NOW() - INTERVAL '60 minutes'
        ORDER BY created_at DESC
    """)
    rows = cur.fetchall()
    cur.close()
    conn.close()
    return rows, True

def send_email(device, event_type, heure, score):
    msg = MIMEMultipart()
    msg["From"]    = EMAIL_CONFIG["sender"]
    msg["To"]      = EMAIL_CONFIG["receiver"]
    msg["Subject"] = f"Anomalie reseau detectee - {device}"

    body = f"""
Bonjour,

Une anomalie reseau a ete detectee hors des heures de travail.

  Equipement : {device}
  Type        : {event_type}
  Heure       : {heure}
  Score ML    : {round(score, 4)}

Consultez le dashboard Grafana pour plus de details :
http://localhost:3000

-- Systeme de Surveillance Reseau Intelligent
    """
    msg.attach(MIMEText(body, "plain"))

    try:
        server = smtplib.SMTP(EMAIL_CONFIG["smtp_host"], EMAIL_CONFIG["smtp_port"])
        server.starttls()
        server.login(EMAIL_CONFIG["sender"], EMAIL_CONFIG["password"])
        server.sendmail(EMAIL_CONFIG["sender"], EMAIL_CONFIG["receiver"], msg.as_string())
        server.quit()
        print(f"[MAIL] Envoye pour {device} - {event_type}")
    except Exception as e:
        print(f"[ERREUR MAIL] {e}")

def main():
    print("[ALERTES] Systeme d'alerte demarre")
    print(f"[ALERTES] Mails envoyes vers : {EMAIL_CONFIG['receiver']}")
    print(f"[ALERTES] Verification toutes les {POLL_INTERVAL} secondes\n")

    while True:
        try:
            if not is_hors_heures():
                print(f"[{datetime.now().strftime('%H:%M:%S')}] Heures de travail - alertes desactivees")
            else:
                anomalies, _ = get_anomalies()
                if anomalies:
                    for row in anomalies:
                        log_id, device, event_type, heure, score = row
                        if log_id not in alerted_ids:
                            print(f"[ANOMALIE] {device} - {event_type} a {heure}")
                            send_email(device, event_type, heure, score)
                            alerted_ids.add(log_id)
                else:
                    print(f"[{datetime.now().strftime('%H:%M:%S')}] Aucune anomalie (hors heures)")

        except Exception as e:
            print(f"[ERREUR] {e}")

        time.sleep(POLL_INTERVAL)

if __name__ == "__main__":
    main()
