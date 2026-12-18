"""
db_handler_multivendor.py
Gestionnaire de base de données PostgreSQL pour le système multi-vendor.

Ce fichier est la couche d'accès aux données (DAL = Data Access Layer).
Tout le code qui touche à la base de données passe par cette classe.
Aucun autre fichier ne fait de requêtes SQL directement.

Structure des tables gérées :
  ┌─────────────┐        ┌──────────────────────────────────────┐
  │  raw_logs   │        │               logs                   │
  │─────────────│        │──────────────────────────────────────│
  │ id          │◄───────│ raw_log_id  (clé étrangère)          │
  │ raw_message │        │ timestamp, device, vendor, event_type│
  │ timestamp   │        │ interface, status, protocol, severity │
  │ processed   │        │ src_ip, dst_ip, analyzed, is_anomaly │
  └─────────────┘        └──────────────────────────────────────┘
  (log brut, texte)      (log parsé et structuré, prêt pour l'IA)

Concept clé — Pool de connexions :
  Au lieu d'ouvrir/fermer une connexion PostgreSQL à chaque requête
  (ce qui est lent), on maintient un pool de 1 à 10 connexions ouvertes
  en permanence. Chaque opération emprunte une connexion et la restitue.
"""

import psycopg2
from psycopg2 import pool               # Pool de connexions
from psycopg2.extras import RealDictCursor  # Curseur qui retourne des dicts au lieu de tuples
import sys
from datetime import datetime


class DatabaseHandler:
    """
    Couche d'accès à PostgreSQL pour les logs réseau multi-vendor.
    Fournit des méthodes simples pour :
      - Insérer des logs bruts (raw_logs)
      - Insérer des logs parsés (logs)
      - Lire les logs non traités
      - Marquer les logs comme traités
      - Lire les statistiques globales
    """

    def __init__(self, db_config):
        """
        Initialise le gestionnaire et crée le pool de connexions.

        Args:
            db_config (dict): Paramètres de connexion PostgreSQL
                              {'host': ..., 'port': ..., 'dbname': ...,
                               'user': ..., 'password': ...}
        """
        self.db_config       = db_config    # Garde les paramètres pour pouvoir recréer le pool
        self.connection_pool = None         # Sera initialisé juste après
        self._create_connection_pool()      # Ouvre les connexions dès la création

    def _create_connection_pool(self):
        """
        Crée un pool de connexions PostgreSQL avec psycopg2.

        SimpleConnectionPool gère un ensemble de connexions réutilisables :
          - minconn=1  : au moins 1 connexion toujours ouverte
          - maxconn=10 : au maximum 10 connexions simultanées

        Si la création échoue (mauvais mdp, BDD éteinte...) → le programme s'arrête
        car rien ne peut fonctionner sans BDD.
        """
        try:
            self.connection_pool = psycopg2.pool.SimpleConnectionPool(
                1,    # minconn : nombre minimum de connexions maintenues ouvertes
                10,   # maxconn : limite pour éviter de surcharger PostgreSQL
                **self.db_config   # Décompresse le dict : host=..., port=..., etc.
            )
            print("[OK] Pool de connexions PostgreSQL cree")
        except Exception as e:
            print(f"[ERREUR] Creation pool: {e}")
            sys.exit(1)   # Arrêt immédiat : sans BDD, le système ne peut pas fonctionner

    def get_connection(self):
        """
        Emprunte une connexion disponible depuis le pool.

        Si toutes les 10 connexions sont déjà utilisées, la méthode attend
        qu'une se libère. Retourne None en cas d'erreur inattendue.

        Returns:
            connection: Objet connexion psycopg2, ou None si erreur
        """
        try:
            return self.connection_pool.getconn()
        except Exception as e:
            print(f"[ERREUR] Connexion: {e}")
            return None

    def release_connection(self, connection):
        """
        Restitue une connexion au pool après utilisation.
        IMPORTANT : toujours appeler cette méthode après get_connection()
        sinon la connexion reste "occupée" et le pool se sature.

        Args:
            connection: La connexion à restituer (peut être None, géré proprement)
        """
        if connection:
            self.connection_pool.putconn(connection)

    def test_connection(self):
        """
        Vérifie que la connexion à PostgreSQL fonctionne en exécutant
        une requête simple : SELECT version().

        Utilisé au démarrage pour détecter rapidement les problèmes de config.

        Returns:
            bool: True si la connexion est opérationnelle, False sinon
        """
        conn = self.get_connection()
        if not conn:
            return False

        try:
            cursor = conn.cursor()
            cursor.execute("SELECT version();")     # Requête la plus simple possible
            version = cursor.fetchone()[0]          # Ex: "PostgreSQL 15.2 on x86_64..."
            print(f"[OK] Connexion PostgreSQL OK")
            print(f"   Version: {version[:50]}...")  # On tronque car la chaîne est longue
            cursor.close()
            self.release_connection(conn)
            return True
        except Exception as e:
            print(f"[ERREUR] Test connexion: {e}")
            if conn:
                self.release_connection(conn)
            return False

    def insert_raw_log(self, log_entry):
        """
        Insère une ligne de log brute dans la table raw_logs.

        La table raw_logs sert de tampon : chaque ligne reçue du fichier .log
        y est stockée immédiatement AVANT d'être parsée. Cela garantit
        qu'aucun log n'est perdu même si le parsing échoue après.

        La colonne 'processed' est initialisée à FALSE automatiquement
        par la BDD (valeur par défaut), ce qui signifie "pas encore parsé".

        La clause RETURNING id permet de récupérer l'ID auto-généré
        par PostgreSQL (SERIAL/BIGSERIAL) sans faire de 2ème requête.

        Args:
            log_entry (str): Le log brut tel quel (une ligne de texte)

        Returns:
            int: L'ID du log inséré (utilisé comme clé étrangère dans logs),
                 ou None si l'insertion a échoué
        """
        conn = self.get_connection()
        if not conn:
            return None

        # %s = paramètre sécurisé (protection contre les injections SQL)
        # RETURNING id = retourne l'ID généré sans faire un SELECT séparé
        query = """
            INSERT INTO raw_logs (raw_message)
            VALUES (%s)
            RETURNING id;
        """

        try:
            cursor = conn.cursor()
            cursor.execute(query, (log_entry,))   # Tuple obligatoire même pour 1 paramètre
            log_id = cursor.fetchone()[0]          # Récupère l'ID retourné par PostgreSQL
            conn.commit()                          # Valide la transaction (écriture effective)
            cursor.close()
            self.release_connection(conn)
            return log_id
        except Exception as e:
            print(f"[ERREUR] Insertion raw_log: {e}")
            conn.rollback()   # Annule la transaction en cas d'erreur pour garder la BDD cohérente
            if conn:
                self.release_connection(conn)
            return None

    def insert_parsed_log(self, parsed_data, raw_log_id=None):
        """
        Insère un log parsé (structuré) dans la table logs.

        Cette table contient les données extraites par les parsers vendor
        (Cisco, Juniper, Huawei, Aruba), prêtes à être utilisées par
        le modèle d'IA pour la détection d'anomalies.

        Champs insérés :
          raw_log_id  → lien vers raw_logs (traçabilité log brut ↔ parsé)
          timestamp   → date/heure de l'événement réseau
          device      → hostname de l'équipement
          device_type → 'router' ou 'switch'
          vendor      → 'CISCO', 'JUNIPER', 'HUAWEI', 'ARUBA'
          device_ip   → IP de l'équipement source
          event       → texte brut du log (copie)
          event_type  → catégorie : 'INTERFACE_DOWN', 'LOGIN_FAILURE'...
          interface   → nom de l'interface concernée
          status      → état : 'up', 'down', 'failed', 'success'...
          protocol    → protocole : 'SSH', 'OSPF', 'BGP', 'DHCP'...
          severity    → gravité de 0 (critique) à 7 (debug)
          src_ip      → IP source (pour les événements sécurité/auth)
          dst_ip      → IP destination
          analyzed    → False au départ, True après analyse par l'IA
          is_anomaly  → False au départ, True si l'IA détecte une anomalie

        Args:
            parsed_data (dict): Dictionnaire des 13 champs produit par les parsers
            raw_log_id (int):   ID dans raw_logs (clé étrangère, peut être None)

        Returns:
            int: ID du log parsé inséré, ou None si échec
        """
        conn = self.get_connection()
        if not conn:
            return None

        query = """
            INSERT INTO logs (
                raw_log_id,
                timestamp,
                device,
                device_type,
                vendor,
                device_ip,
                event,
                event_type,
                interface,
                status,
                protocol,
                severity,
                src_ip,
                dst_ip,
                analyzed,
                is_anomaly
            )
            VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
            RETURNING id;
        """

        try:
            cursor = conn.cursor()
            cursor.execute(query, (
                raw_log_id,                        # FK vers raw_logs
                parsed_data.get('timestamp'),      # datetime ou None
                parsed_data.get('device'),         # hostname
                parsed_data.get('device_type'),    # 'router' ou 'switch'
                parsed_data.get('vendor'),         # 'CISCO', 'JUNIPER'...
                parsed_data.get('device_ip'),      # IP de l'équipement
                parsed_data.get('event'),          # log brut (texte original)
                parsed_data.get('event_type'),     # catégorie d'événement
                parsed_data.get('interface'),      # nom d'interface
                parsed_data.get('status'),         # 'up', 'down', 'failed'...
                parsed_data.get('protocol'),       # 'SSH', 'OSPF', 'BGP'...
                parsed_data.get('severity'),       # entier 0-7
                parsed_data.get('src_ip'),         # IP source
                parsed_data.get('dst_ip'),         # IP destination
                False,   # analyzed  : pas encore analysé par l'IA
                False    # is_anomaly: pas encore classifié comme anomalie
            ))
            log_id = cursor.fetchone()[0]   # ID généré par PostgreSQL
            conn.commit()
            cursor.close()
            self.release_connection(conn)
            return log_id
        except Exception as e:
            print(f"[ERREUR] Insertion parsed_log: {e}")
            print(f"   Data: {parsed_data}")   # Affiche les données pour faciliter le debug
            conn.rollback()
            if conn:
                self.release_connection(conn)
            return None

    def get_unprocessed_raw_logs(self, limit=100):
        """
        Récupère les logs bruts non encore traités depuis raw_logs.

        Un log est "non traité" quand sa colonne processed = FALSE.
        Les logs sont triés par timestamp ASC (ordre chronologique)
        pour traiter les plus anciens en premier (FIFO).

        Le paramètre LIMIT évite de charger des milliers de logs
        d'un coup en mémoire. Le batch les traite par tranches.

        Note : RealDictCursor fait que chaque ligne retournée est un dict
        {'id': 42, 'log_entry': '...', 'created_at': ...}
        au lieu d'un tuple (42, '...', ...) moins lisible.

        Args:
            limit (int): Nombre maximum de logs à récupérer (défaut : 100)

        Returns:
            list[dict]: Liste de dicts avec clés 'id', 'log_entry', 'created_at'
                        Liste vide [] si erreur ou si tout est déjà traité
        """
        conn = self.get_connection()
        if not conn:
            return []

        query = """
            SELECT id,
                   raw_message  AS log_entry,    -- alias pour compatibilité avec le reste du code
                   timestamp    AS created_at
            FROM raw_logs
            WHERE processed = FALSE               -- seulement les logs pas encore parsés
            ORDER BY timestamp ASC               -- FIFO : traiter les plus anciens en premier
            LIMIT %s;
        """

        try:
            # RealDictCursor : retourne des dicts {'id': ..., 'log_entry': ...}
            # plutôt que des tuples (id, log_entry, ...) difficiles à lire
            cursor = conn.cursor(cursor_factory=RealDictCursor)
            cursor.execute(query, (limit,))
            logs = cursor.fetchall()   # Récupère toutes les lignes en mémoire
            cursor.close()
            self.release_connection(conn)
            return logs
        except Exception as e:
            print(f"[ERREUR] Recuperation logs: {e}")
            if conn:
                self.release_connection(conn)
            return []

    def mark_raw_log_processed(self, log_id):
        """
        Marque un log brut comme traité en mettant processed = TRUE.

        Cette méthode est appelée après qu'un log a été parsé (avec succès
        ou non). Elle empêche le système de tenter de le reparser
        lors du prochain batch.

        Pourquoi marquer même les logs en échec de parsing ?
        → Éviter une boucle infinie sur les logs non reconnus (UNKNOWN).
          Un log qu'on ne sait pas parser aujourd'hui, on ne saura pas
          le parser demain non plus.

        Args:
            log_id (int): ID du log à marquer (clé primaire de raw_logs)

        Returns:
            bool: True si la mise à jour a réussi, False sinon
        """
        conn = self.get_connection()
        if not conn:
            return False

        query = """
            UPDATE raw_logs
            SET processed = TRUE
            WHERE id = %s;
        """

        try:
            cursor = conn.cursor()
            cursor.execute(query, (log_id,))
            conn.commit()   # Valide la mise à jour
            cursor.close()
            self.release_connection(conn)
            return True
        except Exception as e:
            print(f"[ERREUR] Marquage log: {e}")
            conn.rollback()
            if conn:
                self.release_connection(conn)
            return False

    def get_statistics(self):
        """
        Exécute 4 requêtes SQL d'agrégation pour obtenir un tableau de bord
        de l'état de la base de données.

        Requêtes exécutées :
          1. raw_logs    → total / processed / pending (en attente)
          2. parsed_logs → total de logs parsés dans la table logs
          3. by_vendor   → répartition par vendor (CISCO, JUNIPER...)
          4. top_events  → top 10 des types d'événements les plus fréquents

        Returns:
            dict: {
              'raw_logs':    {'total': N, 'processed': N, 'pending': N},
              'parsed_logs': {'total': N},
              'by_vendor':   [{'vendor': 'CISCO', 'count': N}, ...],
              'top_events':  [{'event_type': 'INTERFACE_DOWN', 'count': N}, ...]
            }
            Retourne {} si erreur de connexion ou de requête.
        """
        conn = self.get_connection()
        if not conn:
            return {}

        # Les 4 requêtes sont définies dans un dict pour plus de lisibilité
        queries = {

            # Compte total, traités et en attente dans raw_logs
            # FILTER (WHERE ...) est une syntaxe PostgreSQL pour faire des COUNT conditionnels
            'raw_logs': """
                SELECT
                    COUNT(*)                                    AS total,
                    COUNT(*) FILTER (WHERE processed = TRUE)  AS processed,
                    COUNT(*) FILTER (WHERE processed = FALSE) AS pending
                FROM raw_logs;
            """,

            # Compte total de logs parsés dans la table logs
            'parsed_logs': """
                SELECT COUNT(*) AS total FROM logs;
            """,

            # Répartition par vendor, triée du plus fréquent au moins fréquent
            'by_vendor': """
                SELECT
                    vendor,
                    COUNT(*) AS count
                FROM logs
                WHERE vendor IS NOT NULL        -- exclure les lignes sans vendor
                GROUP BY vendor
                ORDER BY count DESC;
            """,

            # Top 10 des types d'événements les plus courants (pour le rapport)
            'by_event_type': """
                SELECT
                    event_type,
                    COUNT(*) AS count
                FROM logs
                WHERE event_type IS NOT NULL    -- exclure les UNKNOWN / NULL
                GROUP BY event_type
                ORDER BY count DESC
                LIMIT 10;                       -- seulement le top 10
            """
        }

        stats = {}   # Dictionnaire résultat à construire

        try:
            cursor = conn.cursor(cursor_factory=RealDictCursor)

            # ── Requête 1 : état de raw_logs ──────────────────────────────────
            cursor.execute(queries['raw_logs'])
            stats['raw_logs'] = dict(cursor.fetchone())   # fetchone car une seule ligne

            # ── Requête 2 : total de logs parsés ──────────────────────────────
            cursor.execute(queries['parsed_logs'])
            stats['parsed_logs'] = dict(cursor.fetchone())

            # ── Requête 3 : répartition par vendor ────────────────────────────
            cursor.execute(queries['by_vendor'])
            # fetchall car plusieurs lignes (une par vendor)
            stats['by_vendor'] = [dict(row) for row in cursor.fetchall()]

            # ── Requête 4 : top 10 des event_types ────────────────────────────
            cursor.execute(queries['by_event_type'])
            stats['top_events'] = [dict(row) for row in cursor.fetchall()]

            cursor.close()
            self.release_connection(conn)
            return stats

        except Exception as e:
            print(f"[ERREUR] Recuperation stats: {e}")
            if conn:
                self.release_connection(conn)
            return {}

    def close_all_connections(self):
        """
        Ferme toutes les connexions du pool PostgreSQL.

        À appeler obligatoirement à la fin du programme pour libérer
        les ressources côté serveur PostgreSQL.
        Si on ne le fait pas, les connexions restent ouvertes jusqu'au timeout
        du serveur (généralement plusieurs minutes).
        """
        if self.connection_pool:
            self.connection_pool.closeall()
            print("[OK] Connexions fermees")


# ─── Test autonome du module ──────────────────────────────────────────────────
# Ce bloc s'exécute seulement si on lance ce fichier directement :
#   python db_handler_multivendor.py
# Il ne s'exécute PAS quand le fichier est importé par un autre module.
if __name__ == "__main__":
    print("Test du DatabaseHandler\n")

    # Paramètres de connexion pour le test local
    test_config = {
        'host':     'localhost',
        'port':     5432,
        'database': 'network_monitoring',
        'user':     'network_admin',
        'password': 'your_db_password'
    }

    db = DatabaseHandler(test_config)

    # Tester la connexion avant de faire quoi que ce soit
    if db.test_connection():
        print("\nStatistiques:")
        stats = db.get_statistics()

        # Afficher l'état de raw_logs (total / traités / en attente)
        print(f"\nRaw logs:")
        for key, value in stats.get('raw_logs', {}).items():
            print(f"  {key}: {value}")

        # Afficher le total de logs parsés
        print(f"\nParsed logs:")
        for key, value in stats.get('parsed_logs', {}).items():
            print(f"  {key}: {value}")

        # Afficher la répartition par vendor
        print(f"\nPar vendor:")
        for vendor_stat in stats.get('by_vendor', []):
            print(f"  {vendor_stat['vendor']}: {vendor_stat['count']}")

        # Afficher les 10 types d'événements les plus fréquents
        print(f"\nTop evenements:")
        for event in stats.get('top_events', []):
            print(f"  {event['event_type']}: {event['count']}")

    # Toujours fermer les connexions à la fin
    db.close_all_connections()
