"""
base_parser.py
Classe de base abstraite pour tous les parsers.
Chaque parser vendor (Cisco, Juniper...) hérite de cette classe
et doit implémenter les méthodes can_parse() et parse().
"""

from abc import ABC, abstractmethod   # ABC = classe abstraite (ne peut pas être instanciée directement)
from datetime import datetime
import re


class BaseParser(ABC):
    """Classe mère dont héritent tous les parsers vendor-specific"""

    def __init__(self):
        self.vendor_name = "UNKNOWN"   # Nom du vendor, redéfini dans chaque sous-classe

        # Compteurs de statistiques pour savoir combien de logs ont été traités/réussis/échoués
        self.stats = {
            'total': 0,    # Nombre total de logs reçus
            'parsed': 0,   # Nombre de logs parsés avec succès
            'failed': 0    # Nombre de logs en échec
        }

    @abstractmethod
    def can_parse(self, log_entry):
        """
        Méthode abstraite : vérifie si ce parser peut traiter ce log.
        Chaque parser l'implémente en cherchant sa signature propre (ex: '%' pour Cisco).

        Args:
            log_entry (str): Une ligne de log brute

        Returns:
            bool: True si le parser reconnaît ce format de log
        """
        pass

    @abstractmethod
    def parse(self, log_entry):
        """
        Méthode abstraite : extrait toutes les informations du log.
        Chaque parser l'implémente selon le format de son vendor.

        Args:
            log_entry (str): Une ligne de log brute

        Returns:
            dict: Dictionnaire avec les 13 champs de la table logs, ou None si échec
        """
        pass

    def _create_parsed_dict(self):
        """
        Crée un dictionnaire vide avec tous les champs attendus par la base de données.
        Appelé au début de chaque parse() pour initialiser la structure.

        Returns:
            dict: Dictionnaire avec tous les champs à None (sauf vendor)
        """
        return {
            'timestamp':   None,              # Date/heure de l'événement
            'device':      None,              # Nom de l'équipement (hostname)
            'device_type': None,              # 'router' ou 'switch'
            'vendor':      self.vendor_name,  # Déjà rempli avec le nom du vendor
            'device_ip':   None,              # Adresse IP de l'équipement
            'event':       None,              # Log brut complet (texte original)
            'event_type':  None,              # Type classifié : INTERFACE_DOWN, LOGIN_FAILURE...
            'interface':   None,              # Nom de l'interface concernée
            'status':      None,              # État : 'up', 'down', 'failed', 'success'...
            'protocol':    None,              # Protocole : SSH, OSPF, BGP, DHCP...
            'severity':    None,              # Niveau de gravité de 0 (critique) à 7 (debug)
            'src_ip':      None,              # Adresse IP source (pour les logs sécurité/auth)
            'dst_ip':      None               # Adresse IP destination
        }

    def _extract_ips(self, text):
        """
        Cherche toutes les adresses IPv4 dans un texte avec une regex.
        Utilisé par les parsers pour extraire src_ip et dst_ip.

        Args:
            text (str): Texte à analyser

        Returns:
            list: Liste des IPs trouvées (ex: ['10.0.0.1', '192.168.1.5'])
        """
        # Regex qui matche 4 groupes de 1 à 3 chiffres séparés par des points
        ip_pattern = r'\b(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\b'
        return re.findall(ip_pattern, text)

    def _parse_timestamp(self, timestamp_str, format_str):
        """
        Convertit une chaîne timestamp en objet datetime Python.
        Retourne None si le format ne correspond pas.

        Args:
            timestamp_str (str): Ex: "Jan 15 10:30:45"
            format_str (str):    Ex: "%b %d %H:%M:%S"

        Returns:
            datetime: Objet datetime ou None en cas d'erreur
        """
        try:
            return datetime.strptime(timestamp_str, format_str)
        except Exception:
            return None

    def _map_severity_to_int(self, severity_value):
        """
        Convertit un niveau de sévérité (texte ou nombre) en entier de 0 à 7.
        Suit la norme syslog : 0 = Emergency (le plus grave), 7 = Debug (le moins grave).

        Args:
            severity_value: Un int, ou un string comme 'error', 'warning', '4'...

        Returns:
            int: Valeur entre 0 et 7
        """
        # Cas 1 : c'est déjà un entier → on s'assure qu'il est dans [0, 7]
        if isinstance(severity_value, int):
            return min(max(severity_value, 0), 7)

        # Cas 2 : c'est un string qui représente un nombre ex: "4"
        if isinstance(severity_value, str) and severity_value.isdigit():
            return min(max(int(severity_value), 0), 7)

        # Cas 3 : c'est un texte → on le convertit avec ce tableau de correspondance
        severity_map = {
            'emergency': 0, 'emerg': 0, 'panic': 0,   # Niveau 0 : urgence totale
            'alert': 1,                                  # Niveau 1 : action immédiate requise
            'critical': 2, 'crit': 2,                   # Niveau 2 : conditions critiques
            'error': 3, 'err': 3,                       # Niveau 3 : erreurs
            'warning': 4, 'warn': 4,                    # Niveau 4 : avertissements
            'notice': 5,                                 # Niveau 5 : événements normaux importants
            'informational': 6, 'info': 6,              # Niveau 6 : informations
            'debug': 7, 'debugging': 7                   # Niveau 7 : debug (le moins grave)
        }

        severity_lower = str(severity_value).lower()
        return severity_map.get(severity_lower, 5)   # Si inconnu → niveau 5 (notice) par défaut

    def get_statistics(self):
        """Retourne les statistiques de parsing avec le taux de succès calculé"""
        success_rate = (self.stats['parsed'] / self.stats['total'] * 100) if self.stats['total'] > 0 else 0
        return {
            **self.stats,
            'success_rate': f"{success_rate:.2f}%"
        }

    def reset_statistics(self):
        """Remet les compteurs à zéro"""
        self.stats = {'total': 0, 'parsed': 0, 'failed': 0}
