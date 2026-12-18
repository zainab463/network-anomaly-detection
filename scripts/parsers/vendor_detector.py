"""
vendor_detector.py
Chef d'orchestre du système de parsing.
Reçoit une ligne de log brute, détecte automatiquement à quel vendor
elle appartient, puis appelle le bon parser pour l'analyser.
"""

from .cisco_parser   import CiscoParser
from .juniper_parser import JuniperParser
from .huawei_parser  import HuaweiParser
from .aruba_parser   import ArubaParser


class VendorDetector:
    """Détecte automatiquement le vendor d'un log et le parse"""

    def __init__(self):
        # Liste des parsers disponibles, testés dans cet ordre de priorité.
        # Cisco en premier car son format '%FACILITY-SEV-MNEMONIC:' est très distinctif.
        self.parsers = [
            CiscoParser(),
            JuniperParser(),
            HuaweiParser(),
            ArubaParser()
        ]

        # Compteur : combien de logs ont été détectés pour chaque vendor
        self.stats = {
            'CISCO':   0,
            'JUNIPER': 0,
            'HUAWEI':  0,
            'ARUBA':   0,
            'UNKNOWN': 0   # Logs qu'aucun parser n'a pu identifier
        }

    def detect_and_parse(self, log_entry):
        """
        Méthode principale : détecte le vendor et parse le log en un seul appel.

        Fonctionnement :
          1. On parcourt la liste des parsers dans l'ordre
          2. Pour chacun, on appelle can_parse() → renvoie True/False
          3. Dès qu'un parser dit "oui je peux", on lui confie le parsing
          4. Si aucun parser ne reconnaît le log → retourne ('UNKNOWN', None)

        Args:
            log_entry (str): Une ligne de log brute

        Returns:
            tuple: (vendor_name, parsed_data)
                   Ex: ('CISCO', {'timestamp': ..., 'event_type': 'INTERFACE_DOWN', ...})
                   ou  ('UNKNOWN', None) si aucun parser n'a réussi
        """
        # Ignorer les lignes vides
        if not log_entry or not log_entry.strip():
            return None, None

        # Essayer chaque parser un par un
        for parser in self.parsers:
            if parser.can_parse(log_entry):          # Ce parser reconnaît-il ce format ?
                parsed_data = parser.parse(log_entry) # Oui → on parse
                if parsed_data:
                    vendor = parser.vendor_name
                    self.stats[vendor] += 1           # On incrémente le compteur du vendor

                    # Détecter le type d'équipement (router/switch) depuis le hostname
                    parsed_data['device_type'] = self._detect_device_type(
                        parsed_data.get('device', '')
                    )
                    return vendor, parsed_data

        # Aucun parser n'a reconnu ce log
        self.stats['UNKNOWN'] += 1
        return 'UNKNOWN', None

    def _detect_device_type(self, hostname):
        """
        Déduit si l'équipement est un routeur ou un switch en analysant son hostname.
        Exemple : 'edge-router-1' → 'router', 'core-sw-2' → 'switch'

        Args:
            hostname (str): Nom de l'équipement extrait du log

        Returns:
            str: 'router' ou 'switch' (switch par défaut si inconnu)
        """
        h = str(hostname).lower()
        # Mots-clés qui indiquent un routeur dans le hostname
        if any(x in h for x in ["router", "routeur", "r1", "r2", "r3", "edge", "wan"]):
            return "router"
        return "switch"   # Par défaut on considère que c'est un switch

    def get_parser_for_vendor(self, vendor_name):
        """
        Retourne l'instance du parser d'un vendor spécifique.
        Utile pour reparser des logs déjà identifiés sans repasser par la détection.

        Args:
            vendor_name (str): 'CISCO', 'JUNIPER', 'HUAWEI' ou 'ARUBA'

        Returns:
            BaseParser: L'instance du parser, ou None si vendor inconnu
        """
        for parser in self.parsers:
            if parser.vendor_name == vendor_name.upper():
                return parser
        return None

    def get_statistics(self):
        """
        Retourne les statistiques de détection : combien de logs par vendor,
        et le pourcentage de chacun sur le total traité.
        """
        total = sum(self.stats.values())

        result = {
            'total_logs': total,
            'by_vendor': self.stats.copy()   # Copie pour éviter de modifier l'original
        }

        # Calcul des pourcentages (seulement si on a traité au moins 1 log)
        if total > 0:
            result['percentages'] = {
                vendor: f"{(count / total * 100):.2f}%"
                for vendor, count in self.stats.items()
            }

        return result

    def reset_statistics(self):
        """Remet tous les compteurs à zéro"""
        for vendor in self.stats:
            self.stats[vendor] = 0


# ─── Test rapide du module ──────────────────────────────────────────────────
if __name__ == "__main__":
    print("Test du VendorDetector\n")

    detector = VendorDetector()

    # Exemples de logs de chaque vendor pour tester la détection
    test_logs = [
        # Cisco  → signature : %LINEPROTO-5-UPDOWN:
        "Jan 15 10:30:45 Router1 %LINEPROTO-5-UPDOWN: Line protocol on Interface GigabitEthernet0/1, changed state to up",

        # Juniper → signature : timestamp ISO 2024-...T...
        "2024-01-15T10:30:45 router1 mib2d[1234]: SNMP_TRAP_LINK_UP: ifIndex 512",

        # Huawei  → signature : %%01IFNET/4/LINK_STATE
        "Jan 15 10:30:45 2024 Switch1 %%01IFNET/4/LINK_STATE(l): GigabitEthernet0/0/1 link status is Up.",

        # Aruba   → signature : <priority> au début
        "<189>Jan 15 10:30:45 Switch1 ports: port 1/1 is now on-line",

        # Inconnu → aucun parser ne le reconnaîtra
        "This is not a valid network log",
    ]

    print("Test de détection:\n")
    for i, log in enumerate(test_logs, 1):
        vendor, parsed = detector.detect_and_parse(log)

        print(f"Log {i}:")
        print(f"  Texte: {log[:80]}...")
        print(f"  Vendor détecté: {vendor}")

        if parsed:
            print(f"  Parsé avec succès")
            print(f"     Device: {parsed.get('device', 'N/A')}")
            print(f"     Event: {parsed.get('event_type', 'N/A')}")
            print(f"     Interface: {parsed.get('interface', 'N/A')}")
        else:
            print(f"  Parsing échoué")
        print()

    print("Statistiques de détection:")
    stats = detector.get_statistics()
    print(f"  Total: {stats['total_logs']} logs")
    print(f"  Par vendor:")
    for vendor, count in stats['by_vendor'].items():
        pct = stats.get('percentages', {}).get(vendor, '0%')
        print(f"    - {vendor}: {count} ({pct})")
