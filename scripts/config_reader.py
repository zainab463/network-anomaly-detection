"""
config_reader.py

But : lire le fichier db_config.ini et fournir les credentials
      à tous les scripts du projet qui en ont besoin.

Utilisé par :
  - predict_from_postgres.py  → get_db_config() pour se connecter à PostgreSQL
  - log_monitor_realtime.py   → get_samba_config() pour accéder au partage réseau
  - alerting.py               → get_email_config() pour envoyer les alertes email

Pourquoi ce fichier existe :
  Sans lui, chaque script écrirait le mot de passe PostgreSQL en dur dans le code.
  Ici les credentials sont centralisés dans db_config.ini — un seul endroit à modifier
  si le mot de passe change, et le fichier .ini peut être exclu du dépôt Git.
"""

import configparser  # lit les fichiers .ini (format clé=valeur par section)
import os            # construit le chemin absolu vers db_config.ini
import sys           # arrête le programme proprement si la config est invalide


class ConfigReader:
    """
    Classe qui charge db_config.ini au démarrage et expose
    les credentials sous forme de dictionnaires Python.

    Utilisation dans un autre script :
        from config_reader import ConfigReader
        cfg = ConfigReader()
        db  = cfg.get_db_config()
        conn = psycopg2.connect(**db)
    """

    def __init__(self, config_file='../config/db_config.ini'):
        """
        But : trouver et charger db_config.ini dès la création de l'objet.

        Paramètre config_file : chemin relatif vers db_config.ini
            par rapport au dossier scripts/ où se trouve ce fichier.
            Par défaut '../config/db_config.ini' → remonte d'un niveau
            puis entre dans le dossier config/.

        os.path.abspath(__file__) garantit que le chemin fonctionne
        peu importe d'où on lance le script Python.
        """
        script_dir       = os.path.dirname(os.path.abspath(__file__))
        self.config_file = os.path.join(script_dir, config_file)
        self.config      = configparser.ConfigParser()
        self._load_config()  # charge le fichier immédiatement

    def _load_config(self):
        """
        But : lire le fichier db_config.ini et le charger en mémoire.
        Appelée par : __init__() — automatiquement à la création de l'objet.

        Si le fichier est introuvable ou illisible → arrêt immédiat avec sys.exit(1).
        On ne continue pas sans config car tous les autres scripts en dépendent.
        """
        if not os.path.exists(self.config_file):
            print(f"[ERREUR] Fichier '{self.config_file}' introuvable!")
            sys.exit(1)  # arrêt propre — inutile de continuer sans configuration
        try:
            self.config.read(self.config_file)
            print("[OK] Configuration chargee")
        except Exception as e:
            print(f"[ERREUR] Lecture config: {e}")
            sys.exit(1)

    def get_db_config(self):
        """
        But : retourner les credentials PostgreSQL sous forme de dictionnaire.
        Appelée par : predict_from_postgres.py → psycopg2.connect(**db)

        Lit la section [database] de db_config.ini :
            [database]
            host     = localhost
            port     = 5432
            database = network_monitoring
            user     = network_admin
            password = your_db_password

        Retourne :
            {
                'host'    : 'localhost',
                'port'    : 5432,          ← entier, pas texte (getint)
                'database': 'network_monitoring',
                'user'    : 'network_admin',
                'password': 'your_db_password'
            }
        """
        try:
            return {
                'host'    : self.config.get('database', 'host'),
                'port'    : self.config.getint('database', 'port'),  # getint → entier directement
                'database': self.config.get('database', 'database'),
                'user'    : self.config.get('database', 'user'),
                'password': self.config.get('database', 'password'),
            }
        except Exception as e:
            print(f"[ERREUR] Config DB: {e}")
            sys.exit(1)

    def get_samba_config(self):
        """
        But : retourner la configuration du partage réseau Samba.
        Appelée par : log_monitor_realtime.py pour accéder aux logs
                      sur le partage réseau de l'Ubuntu Server.

        Lit la section [samba] de db_config.ini :
            [samba]
            share_path   = \\\\192.168.1.100\\logs
            mapped_drive = Z:

        Retourne :
            {
                'share_path'  : '\\\\192.168.1.100\\logs',
                'mapped_drive': 'Z:'
            }
        """
        try:
            return {
                'share_path'  : self.config.get('samba', 'share_path'),
                'mapped_drive': self.config.get('samba', 'mapped_drive'),
            }
        except Exception as e:
            print(f"[ERREUR] Config Samba: {e}")
            sys.exit(1)

    def get_email_config(self):
        """
        But : retourner la configuration SMTP pour l'envoi d'alertes email.
        Appelée par : alerting.py quand une anomalie est détectée.

        Lit la section [email] de db_config.ini :
            [email]
            smtp_host = smtp.gmail.com
            smtp_port = 587
            sender    = sender@example.com
            password  = mot_de_passe_app
            receiver  = admin@example.com

        Retourne :
            {
                'smtp_host': 'smtp.gmail.com',
                'smtp_port': 587,              ← entier (getint)
                'sender'   : 'sender@example.com',
                'password' : 'mot_de_passe_app',
                'receiver' : 'admin@example.com'
            }
        """
        try:
            return {
                'smtp_host': self.config.get('email', 'smtp_host'),
                'smtp_port': self.config.getint('email', 'smtp_port'),  # getint → entier
                'sender'   : self.config.get('email', 'sender'),
                'password' : self.config.get('email', 'password'),
                'receiver' : self.config.get('email', 'receiver'),
            }
        except Exception as e:
            print(f"[ERREUR] Config email: {e}")
            sys.exit(1)