"""
log_monitor_realtime.py
Surveille les fichiers de logs en TEMPS RÉEL avec SAUVEGARDE DES POSITIONS.

Rôle dans le pipeline global :
  Fichier .log (réseau)
       ↓  (watchdog détecte chaque écriture)
  LogFileHandler.on_modified()
       ↓  (lit uniquement les nouvelles lignes)
  process_log_line()
       ↓  (insert dans raw_logs + parse + insert dans logs)
  Base de données PostgreSQL

Concept clé — Sauvegarde des positions (log_positions.json) :
  Quand on lit un fichier texte en temps réel, on doit savoir OU on
  s'est arrêté pour ne pas relire les anciennes lignes au prochain démarrage.
  Python fournit f.tell() → position actuelle en octets depuis le début du fichier.
  On sauvegarde cette position dans un fichier JSON toutes les 10 secondes.
  Au redémarrage, on fait f.seek(position_sauvegardée) pour reprendre là où on s'est arrêté.

Bibliothèque watchdog :
  Au lieu de relire le fichier toutes les N secondes (polling inefficace),
  watchdog utilise les événements du système de fichiers OS (inotify sur Linux,
  FSEvents sur Mac, ReadDirectoryChangesW sur Windows) pour être notifié
  instantanément quand un fichier change.
"""

import os
import sys
import time
import json
from pathlib import Path
from datetime import datetime
from watchdog.observers import Observer              # Surveille le système de fichiers
from watchdog.events import FileSystemEventHandler  # Classe de base pour réagir aux événements

# Ajoute le dossier scripts/ au chemin Python pour les imports locaux
sys.path.insert(0, str(Path(__file__).parent))

from config_reader           import ConfigReader       # Lit db_config.ini
from db_handler_multivendor  import DatabaseHandler    # Gère PostgreSQL
from parsers.vendor_detector import VendorDetector     # Détecte vendor + parse


class LogFileHandler(FileSystemEventHandler):
    """
    Réagit aux événements du système de fichiers (fichier modifié, créé).
    Hérite de FileSystemEventHandler (watchdog) et surcharge ses méthodes.

    Pour chaque changement détecté :
      1. Lit uniquement les nouvelles lignes (depuis la position sauvegardée)
      2. Parse chaque ligne avec VendorDetector
      3. Insère dans PostgreSQL (raw_logs + logs)
      4. Met à jour la position pour le prochain événement
    """

    def __init__(self, db, detector, positions_file):
        """
        Initialise le handler avec les composants partagés.

        Args:
            db (DatabaseHandler):  Connexion PostgreSQL (partagée avec RealtimeLogMonitor)
            detector (VendorDetector): Parser multi-vendor (partagé)
            positions_file (str):  Chemin vers le fichier JSON de positions
                                   Ex: 'log_positions.json'
        """
        super().__init__()   # Initialise la classe parente watchdog

        self.db             = db              # Gestionnaire BDD
        self.detector       = detector        # Détecteur/parser de vendor
        self.positions_file = positions_file  # Chemin du fichier JSON de sauvegarde

        # Dictionnaire : chemin_fichier → position_en_octets
        # Ex: {'/var/log/network.log': 48320}
        # Signifie : on a déjà lu les 48320 premiers octets de ce fichier
        self.file_positions = {}

        # Compteurs pour le rapport périodique (affiché toutes les 60s)
        self.stats = {
            'logs_processed': 0,   # Lignes lues et traitées
            'logs_inserted':  0,   # Lignes insérées avec succès dans parsed_logs
            'errors':         0,   # Échecs (parse ou BDD)
            'by_vendor': {
                'CISCO':   0,
                'JUNIPER': 0,
                'HUAWEI':  0,
                'ARUBA':   0,
                'UNKNOWN': 0
            }
        }

        # Charger les positions sauvegardées lors du dernier arrêt
        self.load_positions()

    def load_positions(self):
        """
        Charge les positions depuis le fichier JSON au démarrage.

        Structure du JSON lu :
          {
            "positions": {"/chemin/fichier.log": 48320, ...},
            "last_update": "2024-01-15 10:30:45",
            "total_files": 2
          }

        Si le fichier n'existe pas (premier démarrage) → positions vides,
        ce qui forcera la lecture depuis le début de chaque fichier.
        Si le fichier est corrompu → positions vides (on repart de zéro).
        """
        if os.path.exists(self.positions_file):
            try:
                with open(self.positions_file, 'r') as f:
                    data = json.load(f)
                    # Récupère le dict des positions (vide par défaut si clé absente)
                    self.file_positions = data.get('positions', {})
                    last_update = data.get('last_update', 'Unknown')
                    print(f"[OK] Positions chargees (derniere MAJ: {last_update})")
                    print(f"     {len(self.file_positions)} fichier(s) en memoire")
            except Exception as e:
                # JSON corrompu ou illisible → on repart de zéro sans planter
                print(f"[WARN] Erreur chargement positions: {e}")
                print("       Demarrage avec positions vides")
                self.file_positions = {}
        else:
            # Premier lancement : pas encore de fichier de positions
            print("[INFO] Aucune position sauvegardee, demarrage initial")
            self.file_positions = {}

    def save_positions(self):
        """
        Sauvegarde les positions courantes dans le fichier JSON.

        Appelée :
          - Après chaque batch de nouvelles lignes (dans process_new_lines)
          - Toutes les 10 secondes dans la boucle principale
          - Une dernière fois à l'arrêt (Ctrl+C)

        Cette sauvegarde fréquente garantit qu'en cas de crash,
        on perd au maximum 10 secondes de position et non tout depuis le démarrage.
        """
        try:
            data = {
                'positions':   self.file_positions,                          # Le dict principal
                'last_update': datetime.now().strftime('%Y-%m-%d %H:%M:%S'), # Horodatage lisible
                'total_files': len(self.file_positions)                      # Pour info
            }

            with open(self.positions_file, 'w') as f:
                json.dump(data, f, indent=2)   # indent=2 pour un JSON lisible par un humain

        except Exception as e:
            print(f"[ERREUR] Sauvegarde positions: {e}")

    def process_new_lines(self, file_path):
        """
        Lit et traite uniquement les nouvelles lignes d'un fichier.

        Mécanisme de position (comme un curseur dans un fichier) :
          - f.seek(position) → saute directement aux octets déjà lus
          - f.readlines()    → lit tout ce qui reste (= les nouvelles lignes)
          - f.tell()         → retourne la nouvelle position pour la prochaine fois

        Exemple :
          Fichier de 1000 octets, position sauvegardée = 800.
          → seek(800) : on saute les 800 premiers octets (déjà lus)
          → readlines() : on lit les 200 derniers octets (nouvelles lignes)
          → tell() retourne 1000 → on sauvegarde 1000 pour la prochaine fois

        Args:
            file_path (str): Chemin absolu du fichier à lire
        """
        try:
            # Récupère la position sauvegardée (0 si fichier inconnu = lecture depuis le début)
            current_pos = self.file_positions.get(file_path, 0)

            with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
                # Sauter les octets déjà traités lors de la session précédente
                f.seek(current_pos)

                # Lire toutes les lignes depuis la position courante
                new_lines = f.readlines()

                # Mémoriser la nouvelle position (fin du fichier après lecture)
                new_pos = f.tell()
                self.file_positions[file_path] = new_pos   # Mise à jour en mémoire

            # Traiter chaque nouvelle ligne une par une
            for line in new_lines:
                line = line.strip()    # Supprimer \n et espaces en fin de ligne
                if not line:
                    continue           # Ignorer les lignes vides

                self.process_log_line(line)

            # Sauvegarder les positions après chaque batch (si au moins 1 ligne)
            if len(new_lines) > 0:
                self.save_positions()

        except Exception as e:
            print(f"[ERREUR] Lecture fichier {file_path}: {e}")

    def process_log_line(self, log_line):
        """
        Traite une ligne de log individuelle en temps réel.

        Pipeline en 6 étapes :
          1. Insérer le log brut dans raw_logs → obtenir son ID
          2. Détecter le vendor + parser (VendorDetector)
          3. Insérer le log parsé dans logs (avec l'ID brut comme FK)
          4. Marquer le log brut comme 'processed = TRUE'
          5. Incrémenter les compteurs de statistiques
          6. Afficher une ligne de suivi en temps réel dans le terminal

        C'est la même logique que MultiVendorLogProcessor.process_log_line()
        mais exécutée immédiatement à chaque nouvelle ligne, sans batch.

        Args:
            log_line (str): Une ligne de log brute (déjà stripée)
        """
        try:
            # ── Étape 1 : persister le log brut ──────────────────────────────
            raw_id = self.db.insert_raw_log(log_line)
            if not raw_id:
                self.stats['errors'] += 1
                return

            # ── Étape 2 : détecter le vendor et parser ────────────────────────
            vendor, parsed_data = self.detector.detect_and_parse(log_line)

            if not parsed_data:
                # Log non reconnu : marquer quand même pour ne pas le retraiter
                print(f"[WARN] Non parse: {log_line[:80]}...")
                self.db.mark_raw_log_processed(raw_id)
                self.stats['errors'] += 1
                self.stats['by_vendor']['UNKNOWN'] += 1
                return

            # ── Étape 3 : insérer le log parsé ───────────────────────────────
            parsed_id = self.db.insert_parsed_log(parsed_data, raw_id)

            if not parsed_id:
                self.stats['errors'] += 1
                return

            # ── Étape 4 : marquer le log brut comme traité ────────────────────
            self.db.mark_raw_log_processed(raw_id)

            # ── Étape 5 : mettre à jour les compteurs ─────────────────────────
            self.stats['logs_processed'] += 1
            self.stats['logs_inserted']  += 1
            self.stats['by_vendor'][vendor] += 1

            # ── Étape 6 : affichage temps réel dans le terminal ───────────────
            # Format : [HH:MM:SS] [VENDOR  ] EVENT_TYPE           | DEVICE          | log...
            timestamp = datetime.now().strftime("%H:%M:%S")
            print(
                f"[{timestamp}] "
                f"[{vendor:8}] "                                         # vendor aligné sur 8 chars
                f"{parsed_data.get('event_type', 'UNKNOWN'):20} | "     # event_type sur 20 chars
                f"{parsed_data.get('device', 'N/A'):15} | "             # device sur 15 chars
                f"{log_line[:60]}..."                                     # début du log brut
            )

        except Exception as e:
            print(f"[ERREUR] Traitement log: {e}")
            self.stats['errors'] += 1

    def on_modified(self, event):
        """
        Méthode watchdog appelée automatiquement quand un fichier est modifié.

        Watchdog surveille le répertoire et appelle cette méthode dès que
        l'OS signale un changement (nouvelle écriture dans un fichier .log ou .txt).

        On ignore les événements sur les répertoires (is_directory = True)
        car on ne traite que les fichiers de logs.

        Args:
            event (FileModifiedEvent): Événement watchdog avec event.src_path
        """
        if event.is_directory:
            return   # Ignorer les modifications de répertoire (création de sous-dossier, etc.)

        # Filtrer : seulement les fichiers .log et .txt
        if event.src_path.endswith(('.log', '.txt')):
            self.process_new_lines(event.src_path)

    def on_created(self, event):
        """
        Méthode watchdog appelée quand un nouveau fichier apparaît dans le répertoire surveillé.

        Quand un nouveau fichier .log est créé (ex: rotation de logs quotidienne),
        on l'initialise à la position 0 pour lire tout son contenu depuis le début,
        puis on le traite immédiatement.

        Args:
            event (FileCreatedEvent): Événement watchdog avec event.src_path
        """
        if event.is_directory:
            return

        if event.src_path.endswith(('.log', '.txt')):
            print(f"\n[NOUVEAU] Fichier detecte: {event.src_path}")
            # Position 0 = commencer la lecture depuis le tout début du nouveau fichier
            self.file_positions[event.src_path] = 0
            self.save_positions()
            self.process_new_lines(event.src_path)

    def print_statistics(self):
        """
        Affiche un rapport de statistiques.
        Appelée toutes les 60 secondes depuis la boucle principale de RealtimeLogMonitor.
        Permet de suivre l'activité sans chercher dans les logs du terminal.
        """
        print("\n" + "=" * 70)
        print("STATISTIQUES TEMPS REEL")
        print("=" * 70)
        print(f"Logs traites: {self.stats['logs_processed']}")
        print(f"Logs inseres: {self.stats['logs_inserted']}")
        print(f"Erreurs: {self.stats['errors']}")
        print("\nPar vendor:")
        for vendor, count in self.stats['by_vendor'].items():
            if count > 0:
                pct = (count / self.stats['logs_processed'] * 100) if self.stats['logs_processed'] > 0 else 0
                print(f"  {vendor:8}: {count:5} ({pct:.1f}%)")
        print("=" * 70 + "\n")


class RealtimeLogMonitor:
    """
    Orchestre la surveillance en temps réel d'un répertoire de logs.

    Responsabilités :
      - Créer et configurer l'Observer watchdog
      - Gérer le rattrapage des logs manqués pendant l'arrêt du moniteur
      - Initialiser les nouveaux fichiers non encore connus
      - Lancer la boucle principale avec sauvegarde périodique des positions
      - Arrêter proprement sur Ctrl+C
    """

    def __init__(self, db_config, watch_directory, positions_file='log_positions.json'):
        """
        Initialise le moniteur avec tous ses composants.

        Args:
            db_config (dict):       Paramètres PostgreSQL
            watch_directory (str):  Répertoire à surveiller (ex: 'Z:\\' sur Windows,
                                    '/mnt/logs' sur Linux) — typiquement un partage réseau
            positions_file (str):   Nom du fichier JSON de sauvegarde des positions
                                    (défaut : 'log_positions.json' dans le répertoire courant)
        """
        self.watch_directory = Path(watch_directory)
        self.positions_file  = positions_file

        print("=" * 70)
        print("MONITEUR DE LOGS EN TEMPS REEL v2.0")
        print("=" * 70)
        print(f"\nRepertoire surveille: {self.watch_directory}")
        print(f"Fichier positions: {self.positions_file}")
        print()

        # Connexion BDD et parsers
        self.db       = DatabaseHandler(db_config)
        self.detector = VendorDetector()

        # Handler : réagit aux événements watchdog (modification/création de fichiers)
        self.event_handler = LogFileHandler(self.db, self.detector, self.positions_file)

        # Observer : surveille le répertoire et notifie le handler
        self.observer = Observer()
        self.observer.schedule(
            self.event_handler,          # Qui appeler quand un événement se produit
            str(self.watch_directory),   # Répertoire à surveiller
            recursive=False              # Ne pas surveiller les sous-répertoires
        )

    def initialize_new_files(self):
        """
        Détecte les fichiers .log et .txt non encore connus du système
        et initialise leur position à la FIN du fichier.

        Pourquoi à la FIN et pas au début ?
        Parce que les fichiers existants contiennent déjà des logs anciens
        qu'on ne veut pas retraiter. On ne veut surveiller que les nouvelles
        lignes qui seront écrites APRÈS le démarrage du moniteur.

        (Les logs manqués pendant l'arrêt sont gérés par catchup_missed_logs,
        qui utilise les positions sauvegardées, pas cette méthode.)
        """
        print("[INIT] Verification des nouveaux fichiers...")

        new_files = 0

        # Parcourir tous les .log du répertoire surveillé
        for file_path in self.watch_directory.glob('*.log'):
            str_path = str(file_path)

            # Seulement les fichiers pas encore dans notre dictionnaire de positions
            if str_path not in self.event_handler.file_positions:
                try:
                    with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
                        f.seek(0, 2)   # 0 = offset, 2 = SEEK_END (aller à la fin du fichier)
                        pos = f.tell() # Position en octets = taille actuelle du fichier
                        self.event_handler.file_positions[str_path] = pos

                    print(f"  [NOUVEAU] {file_path.name} (position: {pos})")
                    new_files += 1
                except Exception as e:
                    print(f"  [ERREUR] {file_path.name}: {e}")

        # Même traitement pour les .txt (logs exportés depuis certains équipements)
        for file_path in self.watch_directory.glob('*.txt'):
            str_path = str(file_path)

            if str_path not in self.event_handler.file_positions:
                try:
                    with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
                        f.seek(0, 2)   # Aller à la fin
                        pos = f.tell()
                        self.event_handler.file_positions[str_path] = pos

                    print(f"  [NOUVEAU] {file_path.name} (position: {pos})")
                    new_files += 1
                except Exception as e:
                    print(f"  [ERREUR] {file_path.name}: {e}")

        if new_files > 0:
            # Sauvegarder les nouvelles positions immédiatement
            self.event_handler.save_positions()
            print(f"\n[OK] {new_files} nouveau(x) fichier(s) initialise(s)")
        else:
            print("[OK] Aucun nouveau fichier")

        print()

    def catchup_missed_logs(self):
        """
        Traite les logs écrits dans les fichiers PENDANT que le moniteur était arrêté.

        Scénario : le moniteur s'est arrêté à 10h00, position sauvegardée = 50 000 octets.
        À 10h30 on le redémarre, le fichier fait maintenant 75 000 octets.
        → Il y a 25 000 octets de logs manqués qu'il faut traiter avant de continuer.

        Mécanisme :
          - On compare la position sauvegardée avec la taille actuelle du fichier
          - Si taille > position sauvegardée → il y a des logs manqués
          - On appelle process_new_lines() qui fera seek(position_sauvegardée)
            et lira exactement les octets manqués
        """
        known_files = list(self.event_handler.file_positions.keys())
        if not known_files:
            return   # Aucun fichier connu = premier démarrage, rien à rattraper

        print("[RATTRAPAGE] Traitement des logs manques pendant l'arret...")

        for file_path in known_files:
            if Path(file_path).exists():
                old_pos      = self.event_handler.file_positions[file_path]  # Position sauvegardée
                current_size = Path(file_path).stat().st_size                  # Taille actuelle

                if current_size > old_pos:
                    # Il y a des octets non lus depuis le dernier arrêt
                    missed = current_size - old_pos
                    print(f"  {Path(file_path).name} : {missed} octets non traites")
                    # process_new_lines fera seek(old_pos) et lira jusqu'à current_size
                    self.event_handler.process_new_lines(file_path)

        print("[RATTRAPAGE] Termine\n")

    def start(self):
        """
        Démarre la surveillance en temps réel.

        Séquence de démarrage :
          1. Vérifier que le répertoire à surveiller existe
          2. Rattraper les logs manqués (catchup_missed_logs)
          3. Initialiser les nouveaux fichiers inconnus (initialize_new_files)
          4. Lancer l'Observer watchdog en arrière-plan (thread séparé)
          5. Entrer dans la boucle principale :
               - Sauvegarde des positions toutes les 10 secondes
               - Affichage des statistiques toutes les 60 secondes
          6. Sur Ctrl+C : arrêt propre (sauvegarde finale + fermeture BDD)

        La boucle principale (while True + time.sleep(1)) est nécessaire
        même si watchdog fonctionne dans un thread séparé, car sans elle
        le programme principal se terminerait immédiatement.
        """
        if not self.watch_directory.exists():
            print(f"[ERREUR] Repertoire introuvable: {self.watch_directory}")
            return

        print("[OK] Repertoire accessible")

        # ── Phase 1 : rattrapage des logs manqués ─────────────────────────────
        self.catchup_missed_logs()

        # ── Phase 2 : initialisation des nouveaux fichiers ────────────────────
        self.initialize_new_files()

        print("=" * 70)
        print("[SURVEILLANCE ACTIVE]")
        print("=" * 70)
        print("\nEn attente de nouveaux logs...")
        print("(Appuyez sur Ctrl+C pour arreter)\n")

        # ── Phase 3 : démarrer l'Observer dans un thread d'arrière-plan ───────
        # L'Observer surveille le répertoire et appelle event_handler.on_modified()
        # chaque fois que watchdog détecte un changement (dans son propre thread)
        self.observer.start()

        try:
            # Mémoriser les derniers moments de sauvegarde/affichage de stats
            last_stats = time.time()
            last_save  = time.time()

            # ── Boucle principale ──────────────────────────────────────────────
            # Tourne indéfiniment, 1 itération par seconde.
            # Le vrai travail se passe dans le thread watchdog (on_modified/on_created),
            # cette boucle sert juste à maintenir le programme en vie et faire les tâches périodiques.
            while True:
                time.sleep(1)   # Libère le CPU (sans ça : 100% CPU pour rien)

                # Sauvegarde des positions toutes les 10 secondes
                # (protection contre un crash entre deux sauvegardes)
                if time.time() - last_save > 10:
                    self.event_handler.save_positions()
                    last_save = time.time()

                # Affichage des statistiques toutes les 60 secondes
                # (permet de voir l'activité sans chercher dans le terminal)
                if time.time() - last_stats > 60:
                    self.event_handler.print_statistics()
                    last_stats = time.time()

        except KeyboardInterrupt:
            # ── Arrêt propre sur Ctrl+C ───────────────────────────────────────
            print("\n\n[ARRET] Arret demande...")

            # Sauvegarde finale des positions avant de quitter
            # (garantit qu'on ne retraitera pas les logs déjà lus au prochain démarrage)
            print("[SAVE] Sauvegarde finale des positions...")
            self.event_handler.save_positions()

            # Arrêter l'Observer watchdog (thread d'arrière-plan)
            self.observer.stop()
            self.event_handler.print_statistics()   # Rapport final

        # Attendre que le thread Observer se termine proprement avant de continuer
        self.observer.join()
        self.db.close_all_connections()   # Libérer les connexions PostgreSQL
        print("\n[OK] Surveillance terminee")


def main():
    """
    Point d'entrée du script.

    Lit la configuration depuis db_config.ini :
      - Paramètres PostgreSQL (host, port, dbname, user, password)
      - Répertoire à surveiller (mapped_drive dans la section [samba])
        → typiquement un lecteur réseau mappé (ex: Z:\\) pointant vers
          le dossier de logs des équipements réseau

    Crée le moniteur et le démarre directement (pas de menu interactif
    contrairement à log_processor_multivendor.py).
    """
    # Lire toute la configuration depuis config/db_config.ini
    config    = ConfigReader()
    db_config = config.get_db_config()

    # Répertoire à surveiller (lecteur réseau Samba ou dossier local)
    watch_directory = config.get_samba_config()["mapped_drive"]

    # Fichier JSON pour persister les positions entre les redémarrages
    positions_file = "log_positions.json"

    # Créer et démarrer le moniteur (bloquant jusqu'à Ctrl+C)
    monitor = RealtimeLogMonitor(db_config, watch_directory, positions_file)
    monitor.start()


# Exécuté seulement si lancé directement (pas si importé comme module)
if __name__ == "__main__":
    main()
