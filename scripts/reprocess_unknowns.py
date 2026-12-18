"""
reprocess_unknowns.py
Met a jour les enregistrements UNKNOWN dans la table logs
en re-parsant le log brut avec les parsers mis a jour.

Strategie : UPDATE en place (pas de suppression)
=> preserves id, raw_log_id, analyzed, is_anomaly, anomaly_score
"""

import sys
from pathlib import Path
from datetime import datetime

sys.path.insert(0, str(Path(__file__).parent))

from parsers.vendor_detector import VendorDetector
from db_handler_multivendor import DatabaseHandler
from config_reader import ConfigReader


def get_unknown_logs(db, batch_size=500):
    """Recupere les logs UNKNOWN avec leur message brut"""
    conn = db.get_connection()
    if not conn:
        return []
    query = """
        SELECT l.id, l.raw_log_id, r.raw_message
        FROM logs l
        JOIN raw_logs r ON l.raw_log_id = r.id
        WHERE l.event_type = 'UNKNOWN'
        ORDER BY l.id
        LIMIT %s;
    """
    try:
        from psycopg2.extras import RealDictCursor
        cursor = conn.cursor(cursor_factory=RealDictCursor)
        cursor.execute(query, (batch_size,))
        rows = cursor.fetchall()
        cursor.close()
        db.release_connection(conn)
        return rows
    except Exception as e:
        print(f"[ERREUR] Lecture UNKNOWN: {e}")
        db.release_connection(conn)
        return []


def count_unknowns(db):
    """Compte le nombre de logs UNKNOWN"""
    conn = db.get_connection()
    if not conn:
        return 0
    try:
        cursor = conn.cursor()
        cursor.execute("SELECT COUNT(*) FROM logs WHERE event_type = 'UNKNOWN';")
        count = cursor.fetchone()[0]
        cursor.close()
        db.release_connection(conn)
        return count
    except Exception as e:
        print(f"[ERREUR] Comptage: {e}")
        db.release_connection(conn)
        return 0


def update_log_record(db, log_id, parsed_data):
    """Met a jour un enregistrement logs avec les nouvelles donnees parsees"""
    conn = db.get_connection()
    if not conn:
        return False
    query = """
        UPDATE logs SET
            event_type = %s,
            vendor     = %s,
            device     = %s,
            device_ip  = %s,
            interface  = %s,
            status     = %s,
            protocol   = %s,
            severity   = %s,
            src_ip     = %s,
            dst_ip     = %s
        WHERE id = %s;
    """
    try:
        cursor = conn.cursor()
        cursor.execute(query, (
            parsed_data.get('event_type'),
            parsed_data.get('vendor'),
            parsed_data.get('device'),
            parsed_data.get('device_ip'),
            parsed_data.get('interface'),
            parsed_data.get('status'),
            parsed_data.get('protocol'),
            parsed_data.get('severity'),
            parsed_data.get('src_ip'),
            parsed_data.get('dst_ip'),
            log_id,
        ))
        conn.commit()
        cursor.close()
        db.release_connection(conn)
        return True
    except Exception as e:
        print(f"[ERREUR] Update log {log_id}: {e}")
        conn.rollback()
        db.release_connection(conn)
        return False


def reprocess_unknowns():
    config = ConfigReader()
    db_config = config.get_db_config()
    db = DatabaseHandler(db_config)
    detector = VendorDetector()

    print("=" * 65)
    print("RETRAITEMENT DES LOGS UNKNOWN")
    print("=" * 65)

    total_unknown = count_unknowns(db)
    print(f"\nLogs UNKNOWN en base : {total_unknown}")

    if total_unknown == 0:
        print("[OK] Aucun log UNKNOWN a traiter.")
        db.close_all_connections()
        return

    stats = {
        'traites':    0,
        'resolus':    0,
        'toujours_unknown': 0,
        'erreurs':    0,
        'par_type':   {},
    }

    batch_size = 500
    start = datetime.now()

    while True:
        rows = get_unknown_logs(db, batch_size)
        if not rows:
            break

        for row in rows:
            log_id     = row['id']
            raw_msg    = row['raw_message']
            stats['traites'] += 1

            try:
                vendor, parsed_data = detector.detect_and_parse(raw_msg)

                if not parsed_data:
                    stats['toujours_unknown'] += 1
                    continue

                new_type = parsed_data.get('event_type', 'UNKNOWN')

                if new_type == 'UNKNOWN':
                    stats['toujours_unknown'] += 1
                    continue

                # Mise a jour en base
                if update_log_record(db, log_id, parsed_data):
                    stats['resolus'] += 1
                    stats['par_type'][new_type] = stats['par_type'].get(new_type, 0) + 1
                else:
                    stats['erreurs'] += 1

            except Exception as e:
                print(f"[WARN] Log {log_id}: {e}")
                stats['erreurs'] += 1

        remaining = count_unknowns(db)
        elapsed = (datetime.now() - start).seconds
        print(f"  Traites: {stats['traites']} | Resolus: {stats['resolus']} "
              f"| Encore UNKNOWN: {remaining} | {elapsed}s")

        if remaining == 0 or len(rows) < batch_size:
            break

    # Rapport final
    print("\n" + "=" * 65)
    print("RAPPORT FINAL")
    print("=" * 65)
    print(f"  Total traites        : {stats['traites']}")
    print(f"  Resolus (mis a jour) : {stats['resolus']}")
    print(f"  Toujours UNKNOWN     : {stats['toujours_unknown']}")
    print(f"  Erreurs              : {stats['erreurs']}")

    if stats['par_type']:
        print("\n  Repartition des nouveaux types :")
        for event_type, count in sorted(stats['par_type'].items(),
                                        key=lambda x: -x[1]):
            print(f"    {event_type:<30} {count}")

    remaining = count_unknowns(db)
    print(f"\n  UNKNOWN restants en base : {remaining}")
    print("=" * 65)

    db.close_all_connections()


if __name__ == "__main__":
    reprocess_unknowns()
