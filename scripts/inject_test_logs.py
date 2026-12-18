"""
inject_test_logs.py
Injecte les logs de test (tests/test_logs/) dans la base PostgreSQL
pour démontrer que le système fonctionne avec tous les vendors.
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))

from config_reader import ConfigReader
from db_handler_multivendor import DatabaseHandler
from parsers.vendor_detector import VendorDetector

TEST_LOGS_DIR = Path(__file__).parent.parent / "tests" / "test_logs"

FILES = [
    TEST_LOGS_DIR / "juniper_samples.txt",
    TEST_LOGS_DIR / "huawei_samples.txt",
    TEST_LOGS_DIR / "aruba_samples.txt",
]


def log_already_exists(db, line):
    """Vérifie si ce log brut est déjà dans raw_logs."""
    conn = db.get_connection()
    if not conn:
        return False
    try:
        cursor = conn.cursor()
        cursor.execute(
            "SELECT 1 FROM raw_logs WHERE raw_message = %s LIMIT 1;",
            (line,)
        )
        exists = cursor.fetchone() is not None
        cursor.close()
        db.release_connection(conn)
        return exists
    except Exception:
        db.release_connection(conn)
        return False


def inject_file(filepath, db, detector):
    """Lit un fichier de test et insère uniquement les logs absents de la base."""
    vendor_name = filepath.stem.replace("_samples", "").upper()
    print(f"\n[{vendor_name}] Lecture de {filepath.name}...")

    parsed_ok = 0
    skipped   = 0
    failed    = 0

    with open(filepath, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith("#"):
                continue

            # Ignorer si déjà présent
            if log_already_exists(db, line):
                skipped += 1
                continue

            # 1. Insérer log brut
            raw_id = db.insert_raw_log(line)
            if not raw_id:
                failed += 1
                continue

            # 2. Détecter vendor et parser
            vendor, parsed_data = detector.detect_and_parse(line)

            if not parsed_data:
                print(f"  [WARN] Non parsé : {line[:70]}...")
                db.mark_raw_log_processed(raw_id)
                failed += 1
                continue

            # 3. Insérer log parsé
            parsed_id = db.insert_parsed_log(parsed_data, raw_id)
            if not parsed_id:
                failed += 1
                continue

            # 4. Marquer comme traité
            db.mark_raw_log_processed(raw_id)

            print(f"  [OK] vendor={vendor:8} | device={str(parsed_data.get('device','?')):15} "
                  f"| type={str(parsed_data.get('device_type','?')):8} "
                  f"| event={parsed_data.get('event_type','?')}")
            parsed_ok += 1

    print(f"  --> {parsed_ok} insérés | {skipped} déjà présents | {failed} échecs")
    return parsed_ok, failed


def main():
    print("=" * 65)
    print("  INJECTION DES LOGS DE TEST DANS POSTGRESQL")
    print("=" * 65)

    config = ConfigReader()
    db_config = config.get_db_config()

    db       = DatabaseHandler(db_config)
    detector = VendorDetector()

    total_ok     = 0
    total_failed = 0

    for filepath in FILES:
        if not filepath.exists():
            print(f"\n[ERREUR] Fichier introuvable : {filepath}")
            continue
        ok, failed = inject_file(filepath, db, detector)
        total_ok     += ok
        total_failed += failed

    print("\n" + "=" * 65)
    print("  RÉSUMÉ")
    print("=" * 65)
    print(f"  Total insérés : {total_ok}")
    print(f"  Total échecs  : {total_failed}")

    stats = detector.get_statistics()
    print(f"\n  Répartition par vendor :")
    for vendor, count in stats["by_vendor"].items():
        if count > 0:
            pct = stats.get("percentages", {}).get(vendor, "0%")
            print(f"    {vendor:10} : {count:3} logs  ({pct})")

    db.close_all_connections()
    print("\n  Terminé — les logs sont visibles dans le dashboard.")
    print("=" * 65)


if __name__ == "__main__":
    main()
