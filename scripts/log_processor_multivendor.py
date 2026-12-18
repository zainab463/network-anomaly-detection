"""
log_processor_multivendor.py
Script principal pour le traitement des logs multi-vendor.

Rôle dans le pipeline global :
  fichier .log
      ↓
  log_monitor_realtime.py   ← lit le fichier en temps réel
      ↓
  [table raw_logs en BDD]   ← stocke chaque ligne brute
      ↓
  log_processor_multivendor.py  ← CE FICHIER : lit raw_logs, parse, stocke dans parsed_logs
      ↓
  [table parsed_logs en BDD]    ← données structurées prêtes pour l'IA

Ce script peut être lancé en mode :
  1. Test   → parse des exemples fixes pour vérifier que tout fonctionne
  2. Batch  → traite les logs en attente dans la BDD (par lots de 100)
  3. Stats  → affiche les compteurs sans rien traiter
"""

import sys
import time
import signal
from datetime import datetime
from pathlib import Path

# Ajoute le dossier parent (scripts/) au chemin Python
# pour pouvoir importer les modules locaux (parsers, db_handler...)
sys.path.insert(0, str(Path(__file__).parent))

from parsers.vendor_detector import VendorDetector    # Détecte le vendor et parse
from db_handler_multivendor  import DatabaseHandler   # Gère les connexions PostgreSQL


class MultiVendorLogProcessor:
    """
    Orchestre le pipeline complet :
      raw_logs (BDD) → VendorDetector → parsed_logs (BDD)
    """

    def __init__(self, db_config):
        """
        Initialise le processeur avec la connexion BDD et le détecteur de vendor.

        Args:
            db_config (dict): Paramètres PostgreSQL lus depuis db_config.ini
                              {'host': ..., 'port': ..., 'dbname': ..., 'user': ..., 'password': ...}
        """
        print("=" * 70)
        print("PROCESSEUR DE LOGS MULTI-VENDOR")
        print("=" * 70)
        print()

        print("Initialisation des composants...")

        # Gestionnaire BDD : insère, lit et marque les logs dans PostgreSQL
        self.db = DatabaseHandler(db_config)

        # Détecteur de vendor : identifie Cisco/Juniper/Huawei/Aruba et parse le log
        self.detector = VendorDetector()

        # Compteurs globaux pour le rapport final
        self.stats = {
            'start_time':     None,   # Heure de début du traitement (pour calculer la durée)
            'logs_processed': 0,      # Nombre total de logs lus depuis raw_logs
            'logs_inserted':  0,      # Nombre de logs parsés et insérés dans parsed_logs
            'errors':         0,      # Nombre de logs en échec (non parsés ou erreur BDD)
            'by_vendor': {            # Répartition des logs parsés par vendor
                'CISCO':   0,
                'JUNIPER': 0,
                'HUAWEI':  0,
                'ARUBA':   0,
                'UNKNOWN': 0          # Logs qu'aucun parser n'a reconnus
            }
        }

        # Drapeau utilisé pour arrêter une boucle infinie proprement (Ctrl+C)
        self.running = False

        print("Initialisation terminee\n")

    def test_system(self):
        """
        Mode 1 : teste le pipeline avec des logs d'exemple codés en dur.

        Utile pour vérifier rapidement que les parsers fonctionnent
        sans avoir besoin d'un vrai fichier de logs.
        Chaque vendor a 3 logs de test couvrant différents types d'événements.

        Returns:
            bool: True (toujours, le test ne peut pas échouer au sens strict)
        """
        print("=" * 70)
        print("TEST DU SYSTEME")
        print("=" * 70)
        print()

        # Dictionnaire de logs de test, un vendor par clé
        # Chaque liste contient 3 exemples représentatifs
        test_logs = {
            'CISCO': [
                # Interface qui passe en UP
                "Jan 15 10:30:45 Router1 %LINEPROTO-5-UPDOWN: Line protocol on Interface GigabitEthernet0/1, changed state to up",
                # Connexion admin réussie
                "Jan 15 10:31:00 Switch1 %SEC_LOGIN-5-LOGIN_SUCCESS: Login Success [user: admin] from 192.168.1.50",
                # ACL qui bloque du trafic TCP
                "Jan 15 10:32:00 Firewall1 %SEC-6-IPACCESSLOGP: list 101 denied TCP 192.168.1.100 -> 10.0.0.50",
            ],
            'JUNIPER': [
                # Lien réseau qui remonte (via trap SNMP)
                "2024-01-15T10:30:45 router1 mib2d[1234]: SNMP_TRAP_LINK_UP: ifIndex 512",
                # Commit de configuration validé par admin
                "2024-01-15T10:31:00 router1 mgd[5678]: UI_COMMIT: User 'admin' requested commit",
                # Session BGP établie avec un voisin
                "2024-01-15T10:32:00 router1 rpd[910]: BGP_NEIGHBOR_STATE_CHANGED: BGP peer 10.0.0.2 changed state to Established",
            ],
            'HUAWEI': [
                # Interface Huawei qui passe en Up
                "Jan 15 10:30:45 2024 Switch1 %%01IFNET/4/LINK_STATE(l): GigabitEthernet0/0/1 link status is Up.",
                # Connexion SSH réussie
                "Jan 15 10:31:00 2024 Router1 %%01SSH/4/SSH_LOGIN(l): User admin login successfully from 192.168.1.50.",
                # Modification de configuration
                "Jan 15 10:32:00 2024 Switch1 %%01CFM/3/HWCFGCHANGE: Configuration was changed.",
            ],
            'ARUBA': [
                # Port physique qui passe en ligne (= UP)
                "<189>Jan 15 10:30:45 Switch1 ports: port 1/1 is now on-line",
                # Connexion admin depuis la console
                "<133>Jan 15 10:31:00 Switch1 system: User admin logged in from console",
                # Port instable (flapping)
                "<187>Jan 15 10:32:00 Switch1 FFI: port 1/2-Excessive link state transitions",
            ]
        }

        print("Test de parsing par vendor:\n")

        # Pour chaque vendor, on parse ses logs de test et on affiche le résultat
        for vendor, logs in test_logs.items():
            print(f"[{vendor}]")
            for i, log in enumerate(logs, 1):
                # detect_and_parse() retourne (vendor_détecté, dict_parsé)
                detected_vendor, parsed = self.detector.detect_and_parse(log)

                if parsed:
                    print(f"  [OK] Log {i} parse")
                    print(f"       Device: {parsed.get('device', 'N/A')}")
                    print(f"       Event: {parsed.get('event_type', 'N/A')}")
                    print(f"       Interface: {parsed.get('interface', 'N/A')}")
                    print(f"       Status: {parsed.get('status', 'N/A')}")
                else:
                    print(f"  [ERREUR] Log {i} echec parsing")
            print()

        # Afficher les stats accumulées par le VendorDetector pendant le test
        print("Statistiques de detection:")
        det_stats = self.detector.get_statistics()
        print(f"  Total: {det_stats['total_logs']}")
        for vendor, count in det_stats['by_vendor'].items():
            pct = det_stats.get('percentages', {}).get(vendor, '0%')
            print(f"  - {vendor}: {count} ({pct})")

        return True

    def process_log_line(self, log_line):
        """
        Traite une seule ligne de log : insère le log brut, le parse,
        insère le résultat parsé, puis marque le log brut comme traité.

        Utilisé pour le traitement en temps réel (log par log).
        Le mode batch utilise process_batch() à la place.

        Pipeline pour un log :
          1. Insérer le log brut dans raw_logs → obtenir son ID
          2. Détecter le vendor + parser le log
          3. Insérer les données parsées dans parsed_logs (avec l'ID brut comme FK)
          4. Marquer le log brut comme 'processed = True'
          5. Mettre à jour les compteurs internes

        Args:
            log_line (str): Une ligne de log brute

        Returns:
            bool: True si tout s'est bien passé, False en cas d'erreur
        """
        try:
            # ── Étape 1 : persister le log brut ──────────────────────────────
            # insert_raw_log() retourne l'ID auto-généré par PostgreSQL (ou None si erreur)
            raw_id = self.db.insert_raw_log(log_line)
            if not raw_id:
                self.stats['errors'] += 1
                return False

            # ── Étape 2 : détecter le vendor et parser ────────────────────────
            # detect_and_parse() retourne ('CISCO', {...}) ou ('UNKNOWN', None)
            vendor, parsed_data = self.detector.detect_and_parse(log_line)

            if not parsed_data:
                # Log non reconnu : on le marque quand même comme traité pour ne pas le retraiter
                print(f"[WARN] Echec parsing log ID {raw_id}")
                self.db.mark_raw_log_processed(raw_id)
                self.stats['errors'] += 1
                self.stats['by_vendor']['UNKNOWN'] += 1
                return False

            # ── Étape 3 : insérer le log parsé avec la clé étrangère ──────────
            # raw_id lie parsed_logs à raw_logs (relation 1-to-1)
            parsed_id = self.db.insert_parsed_log(parsed_data, raw_id)

            if not parsed_id:
                self.stats['errors'] += 1
                return False

            # ── Étape 4 : marquer le log brut comme traité ────────────────────
            # Évite de le retraiter lors du prochain batch
            self.db.mark_raw_log_processed(raw_id)

            # ── Étape 5 : mettre à jour les compteurs ─────────────────────────
            self.stats['logs_processed'] += 1
            self.stats['logs_inserted']  += 1
            self.stats['by_vendor'][vendor] += 1

            return True

        except Exception as e:
            print(f"[ERREUR] Traitement log: {e}")
            self.stats['errors'] += 1
            return False

    def process_batch(self, batch_size=100):
        """
        Mode 2 : traite un lot de logs non traités présents dans raw_logs.

        Au lieu de traiter les logs un par un (process_log_line),
        cette méthode récupère plusieurs logs d'un coup depuis la BDD
        et les traite en boucle. Plus efficace pour rattraper un retard.

        Flux :
          1. Récupérer jusqu'à `batch_size` logs non traités depuis raw_logs
          2. Pour chacun : détecter + parser + insérer dans parsed_logs
          3. Marquer chaque log comme traité (même s'il a échoué)
          4. Retourner le nombre de logs parsés avec succès

        Args:
            batch_size (int): Nombre maximum de logs à traiter en une seule fois
                              (défaut : 100 pour ne pas surcharger la mémoire)

        Returns:
            int: Nombre de logs parsés et insérés avec succès dans ce batch.
                 Retourne 0 s'il n'y a plus rien à traiter.
        """
        # Récupère les logs en attente (processed = False dans raw_logs)
        raw_logs = self.db.get_unprocessed_raw_logs(limit=batch_size)

        # Si la table est vide ou tout est déjà traité → on s'arrête
        if not raw_logs:
            return 0

        print(f"Traitement de {len(raw_logs)} logs...")

        processed_count = 0   # Compteur de succès pour ce batch uniquement

        for raw_log in raw_logs:
            log_id    = raw_log['id']         # ID dans raw_logs (clé primaire)
            log_entry = raw_log['log_entry']  # Texte brut du log

            # Détecter le vendor et parser
            vendor, parsed_data = self.detector.detect_and_parse(log_entry)

            if parsed_data:
                # Parsing réussi → insérer dans parsed_logs avec la FK vers raw_logs
                if self.db.insert_parsed_log(parsed_data, log_id):
                    processed_count += 1
                    self.stats['by_vendor'][vendor] += 1
            else:
                # Parsing échoué → compter comme UNKNOWN mais on continue quand même
                self.stats['by_vendor']['UNKNOWN'] += 1

            # Toujours marquer comme traité, même en cas d'échec de parsing
            # pour éviter de boucler indéfiniment sur les mêmes logs non reconnus
            self.db.mark_raw_log_processed(log_id)

        # Mettre à jour les compteurs globaux
        self.stats['logs_processed'] += len(raw_logs)     # Total lu depuis BDD
        self.stats['logs_inserted']  += processed_count   # Total inséré avec succès

        print(f"[OK] {processed_count}/{len(raw_logs)} logs parses avec succes")
        return processed_count

    def print_statistics(self):
        """
        Affiche un rapport complet des statistiques de traitement :
          - Durée totale d'exécution
          - Nombre de logs traités / insérés / en erreur
          - Répartition par vendor
          - État actuel des tables raw_logs et parsed_logs en BDD
        """
        print("\n" + "=" * 70)
        print("STATISTIQUES DE TRAITEMENT")
        print("=" * 70)

        # Calculer la durée si le traitement a bien démarré
        if self.stats['start_time']:
            elapsed = datetime.now() - self.stats['start_time']
            print(f"Duree: {elapsed}")

        print(f"\nLogs traites: {self.stats['logs_processed']}")   # Lus depuis raw_logs
        print(f"Logs inseres: {self.stats['logs_inserted']}")      # Insérés dans parsed_logs
        print(f"Erreurs: {self.stats['errors']}")                  # Échecs (parse ou BDD)

        # Répartition par vendor (seulement les vendors avec au moins 1 log)
        print(f"\nPar vendor:")
        for vendor, count in self.stats['by_vendor'].items():
            if count > 0:
                # Pourcentage calculé sur les logs_processed (pas logs_inserted)
                pct = (count / self.stats['logs_processed'] * 100) if self.stats['logs_processed'] > 0 else 0
                print(f"  - {vendor}: {count} ({pct:.1f}%)")

        # État des tables en base de données (requêtes COUNT directement en BDD)
        print(f"\nBase de donnees:")
        db_stats = self.db.get_statistics()

        if 'raw_logs' in db_stats:
            print(f"  Raw logs total: {db_stats['raw_logs'].get('total', 0)}")
            print(f"  Processed: {db_stats['raw_logs'].get('processed', 0)}")   # Déjà traités
            print(f"  Pending: {db_stats['raw_logs'].get('pending', 0)}")        # En attente

        if 'parsed_logs' in db_stats:
            print(f"  Parsed logs: {db_stats['parsed_logs'].get('total', 0)}")

        print("=" * 70 + "\n")

    def stop(self):
        """
        Arrête proprement le processeur :
          1. Passe le drapeau running à False (stoppe les boucles)
          2. Affiche les statistiques finales
          3. Ferme toutes les connexions PostgreSQL

        Appelé à la fin du main() ou sur réception d'un signal (Ctrl+C).
        """
        self.running = False
        print("\nArret du processeur...")
        self.print_statistics()
        self.db.close_all_connections()   # Libère les connexions du pool PostgreSQL
        print("Arret termine")


def main():
    """
    Point d'entrée du script.

    Lit la configuration BDD depuis db_config.ini,
    crée le processeur, puis propose un menu interactif :
      1 → Test avec logs d'exemple (vérifie que les parsers fonctionnent)
      2 → Mode batch : traite tous les logs en attente dans raw_logs
      3 → Affiche uniquement les statistiques sans traiter

    Le mode batch boucle par tranches de 100 logs et demande
    à l'utilisateur s'il veut continuer après chaque tranche.
    """
    # Lire la configuration BDD depuis config/db_config.ini
    from config_reader import ConfigReader
    config    = ConfigReader()
    db_config = config.get_db_config()

    # Créer le processeur (connecte à la BDD et initialise le VendorDetector)
    processor = MultiVendorLogProcessor(db_config)

    # ── Menu interactif ───────────────────────────────────────────────────────
    print("=" * 70)
    print("MODE D'EXECUTION")
    print("=" * 70)
    print()
    print("1. Test du systeme (logs d'exemple)")
    print("2. Traiter les logs en attente (batch)")
    print("3. Afficher les statistiques")
    print()

    choice = input("Votre choix (1/2/3): ").strip()
    print()

    if choice == '1':
        # Mode test : parse des exemples fixes, rien n'est inséré en BDD
        processor.test_system()

    elif choice == '2':
        # Mode batch : traite les logs raw_logs non encore traités
        processor.stats['start_time'] = datetime.now()   # Démarrer le chrono
        total_processed = 0

        while True:
            # Traiter un lot de 100 logs
            processed = processor.process_batch(batch_size=100)
            total_processed += processed

            if processed == 0:
                # Plus aucun log en attente → on sort de la boucle
                print("[OK] Tous les logs traites")
                break

            # Demander confirmation avant de traiter le prochain lot
            response = input("\nContinuer le traitement ? (o/N): ").strip().lower()
            if response != 'o':
                break   # L'utilisateur a répondu autre chose que 'o' → on s'arrête

        processor.print_statistics()

    elif choice == '3':
        # Mode stats : affiche les compteurs actuels sans rien traiter
        processor.print_statistics()

    else:
        print("[ERREUR] Choix invalide")

    # Fermeture propre dans tous les cas (ferme les connexions BDD)
    processor.stop()


# Point d'entrée : ce bloc ne s'exécute que si le script est lancé directement
# (pas si il est importé par un autre module)
if __name__ == "__main__":
    main()
