import psycopg2
import configparser
import os
from datetime import datetime

def get_db_connection():
    config = configparser.ConfigParser()
    config.read(os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'config', 'db_config.ini'))
    return psycopg2.connect(
        host=config['database']['host'],
        port=config['database']['port'],
        dbname=config['database']['database'],
        user=config['database']['user'],
        password=config['database']['password']
    )

def get_network_context():
    """Lit PostgreSQL et retourne la situation réseau complète pour Mistral."""
    try:
        conn = get_db_connection()
        cur = conn.cursor()

        # 1. Anomalies dernières 30 minutes
        cur.execute("""
            SELECT COUNT(*) FROM logs
            WHERE is_anomaly = TRUE
            AND created_at > NOW() - INTERVAL '30 minutes'
        """)
        anomalies_30min = cur.fetchone()[0]

        # 2. Total logs analysés
        cur.execute("SELECT COUNT(*) FROM logs WHERE analyzed = TRUE")
        total_analyses = cur.fetchone()[0]

        # 3. Logs non analysés
        cur.execute("SELECT COUNT(*) FROM logs WHERE analyzed = FALSE")
        en_attente = cur.fetchone()[0]

        # 4. Top 5 dernières anomalies avec vendor
        cur.execute("""
            SELECT device, vendor, event_type,
                   ROUND(anomaly_score::numeric, 3), severity, interface, created_at
            FROM logs
            WHERE is_anomaly = TRUE
            ORDER BY created_at DESC
            LIMIT 5
        """)
        dernieres_anomalies = cur.fetchall()

        # 5. Equipements les plus touchés
        cur.execute("""
            SELECT device, vendor, COUNT(*) as nb_anomalies
            FROM logs
            WHERE is_anomaly = TRUE
            AND created_at > NOW() - INTERVAL '1 hour'
            GROUP BY device, vendor
            ORDER BY nb_anomalies DESC
            LIMIT 5
        """)
        top_equipements = cur.fetchall()

        # 6. Répartition par event_type
        cur.execute("""
            SELECT event_type, COUNT(*) as count
            FROM logs
            WHERE is_anomaly = TRUE
            AND created_at > NOW() - INTERVAL '1 hour'
            GROUP BY event_type
            ORDER BY count DESC
            LIMIT 8
        """)
        event_types = cur.fetchall()

        # 7. Répartition par vendor
        cur.execute("""
            SELECT vendor, COUNT(*) as total,
                   COUNT(*) FILTER (WHERE is_anomaly = TRUE) as anomalies
            FROM logs
            WHERE analyzed = TRUE
            GROUP BY vendor
            ORDER BY anomalies DESC
        """)
        vendors = cur.fetchall()

        # 8. Pic détecté ? (plus de 10 anomalies en 5 minutes)
        cur.execute("""
            SELECT COUNT(*) FROM logs
            WHERE is_anomaly = TRUE
            AND created_at > NOW() - INTERVAL '5 minutes'
        """)
        pic_5min = cur.fetchone()[0]

        cur.close()
        conn.close()

        # Construction du contexte texte pour Mistral
        context = f"""
=== SITUATION RÉSEAU EN TEMPS RÉEL — {datetime.now().strftime('%d/%m/%Y %H:%M:%S')} ===

📊 STATISTIQUES GÉNÉRALES :
- Anomalies (30 dernières minutes) : {anomalies_30min}
- Anomalies (5 dernières minutes)  : {pic_5min} {"⚠️ PIC DÉTECTÉ !" if pic_5min > 10 else ""}
- Total logs analysés              : {total_analyses}
- Logs en attente d'analyse        : {en_attente}

🔴 DERNIÈRES ANOMALIES DÉTECTÉES :
"""
        if dernieres_anomalies:
            for row in dernieres_anomalies:
                device, vendor, event_type, score, severity, interface, created_at = row
                context += f"  - [{vendor.upper() if vendor else 'UNKNOWN'}] {device} | {event_type} | score: {score} | sévérité: {severity} | interface: {interface}\n"
        else:
            context += "  Aucune anomalie récente détectée ✅\n"

        context += "\n🏆 ÉQUIPEMENTS LES PLUS TOUCHÉS (1 heure) :\n"
        if top_equipements:
            for device, vendor, nb in top_equipements:
                context += f"  - [{vendor.upper() if vendor else 'UNKNOWN'}] {device} : {nb} anomalies\n"
        else:
            context += "  Aucun équipement critique\n"

        context += "\n📋 TYPES D'ANOMALIES (1 heure) :\n"
        if event_types:
            for event_type, count in event_types:
                context += f"  - {event_type} : {count} occurrence(s)\n"
        else:
            context += "  Aucune anomalie\n"

        context += "\n🌐 ÉTAT PAR VENDOR :\n"
        for vendor, total, anomalies in vendors:
            context += f"  - {vendor.upper() if vendor else 'UNKNOWN'} : {anomalies} anomalies / {total} logs\n"

        context += "=" * 60

        return context

    except Exception as e:
        return f"[ERREUR lecture PostgreSQL : {str(e)}]"