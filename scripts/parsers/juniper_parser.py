"""
juniper_parser.py
Parser pour les logs Juniper (JunOS).

Format typique d'un log Juniper :
  2024-01-15T10:30:45 router1 mib2d[1234]: SNMP_TRAP_LINK_UP: ifIndex 512
  └────── timestamp ISO ──────┘ └device─┘ └process[pid]┘  └─tag─┘  └message┘

Contrairement à Cisco qui utilise %FACILITY-SEV-MNEMONIC:,
Juniper utilise un TAG en majuscules suivi du message.
"""

import re
from datetime import datetime
from .base_parser import BaseParser


class JuniperParser(BaseParser):
    """Parser spécialisé pour les logs Juniper"""

    def __init__(self):
        super().__init__()
        self.vendor_name = "JUNIPER"

        self.patterns = {
            # Format standard avec timestamp ISO 8601 :
            # "2024-01-15T10:30:45 hostname process[pid]: EVENT_TAG: message"
            'juniper_standard': r'^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})\s+(\S+)\s+\w+(?:\[\d+\])?:\s+(\w+):\s*(.+)',

            # Format simplifié sans timestamp :
            # "hostname process: EVENT_TAG: message"
            'juniper_simple': r'^(\S+)\s+(\w+):\s+(\w+):\s*(.+)',

            # Détection d'adresse IPv4
            'ip_address': r'\b(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\b',

            # Nom d'interface
            'interface': r'(?:interface|Interface)\s+(\S+)',
        }

    def can_parse(self, log_entry):
        """
        Vérifie si ce log est un log Juniper.
        Signatures Juniper reconnues :
          - Timestamp au format ISO 8601 : '2024-01-15T10:30:45'
          - Mots-clés spécifiques à JunOS comme SNMP_TRAP, UI_COMMIT, L2ALD_, etc.
        """
        if not log_entry:
            return False

        return bool(
            re.match(r'^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}', log_entry) or
            'SNMP_TRAP'       in log_entry or
            'UI_COMMIT'       in log_entry or
            'UI_LOGIN'        in log_entry or
            'CHASSISD'        in log_entry or
            'L2ALD_'          in log_entry or
            'RT_FLOW_'        in log_entry or
            'DOT1X_AUTH'      in log_entry or
            'NTP_CLOCK_SYNC'  in log_entry or
            'SYSTEM_COLD_START' in log_entry
        )

    def parse(self, log_entry):
        """
        Parse une ligne de log Juniper.

        Étapes :
          1. Essaie le format standard (avec timestamp ISO)
          2. Sinon essaie le format simplifié (sans timestamp)
          3. Classifie l'événement via _determine_event_type()
          4. Appelle le sous-parser spécialisé selon le type

        Returns:
            dict ou None si échec
        """
        self.stats['total'] += 1

        if not log_entry or not log_entry.strip():
            self.stats['failed'] += 1
            return None

        parsed = self._create_parsed_dict()
        parsed['event'] = log_entry.strip()   # Log brut conservé tel quel

        try:
            # ── Format standard : timestamp ISO en tête ───────────────────────
            std_match = re.search(self.patterns['juniper_standard'], log_entry)

            if std_match:
                timestamp_str, device, event_tag, message = std_match.groups()
                parsed['timestamp'] = self._parse_iso_timestamp(timestamp_str)
                parsed['device']    = device

            else:
                # ── Format simplifié : pas de timestamp ───────────────────────
                simple_match = re.search(self.patterns['juniper_simple'], log_entry)
                if simple_match:
                    device, process, event_tag, message = simple_match.groups()
                    parsed['device']    = device
                    parsed['timestamp'] = datetime.now()   # Pas de timestamp → heure actuelle
                else:
                    self.stats['failed'] += 1
                    return None

            # ── Classifier l'événement ────────────────────────────────────────
            event_type = self._determine_event_type(
                event_tag if 'event_tag' in locals() else '',
                message
            )
            parsed['event_type'] = event_type

            # ── Sévérité : Juniper utilise parfois <facility.severity> ────────
            parsed['severity'] = self._extract_severity(log_entry)

            # ── Sous-parser selon le type d'événement ────────────────────────
            if 'INTERFACE' in event_type or 'LINK' in event_type:
                self._parse_interface_event(message, parsed)
            elif 'LOGIN' in event_type or 'AUTH' in event_type:
                self._parse_auth_event(message, parsed)
            elif 'CONFIG' in event_type or 'COMMIT' in event_type:
                self._parse_config_event(message, parsed)
            elif 'BGP' in event_type or 'OSPF' in event_type:
                self._parse_routing_event(message, parsed, event_type)
            elif 'CHASSIS' in event_type or 'FAN' in event_type or 'TEMP' in event_type:
                self._parse_system_event(message, parsed)

            self.stats['parsed'] += 1
            return parsed

        except Exception as e:
            print(f"Erreur parsing Juniper: {e}")
            print(f"   Log: {log_entry[:100]}...")
            self.stats['failed'] += 1
            return None

    def _parse_iso_timestamp(self, timestamp_str):
        """
        Convertit un timestamp ISO 8601 en datetime.
        Gère les formats avec et sans millisecondes :
          '2024-01-15T10:30:45'       → OK
          '2024-01-15T10:30:45.123'   → on coupe les millisecondes avant de parser
        """
        try:
            if '.' in timestamp_str:
                # Supprimer la partie millisecondes
                return datetime.strptime(timestamp_str.split('.')[0], "%Y-%m-%dT%H:%M:%S")
            return datetime.strptime(timestamp_str, "%Y-%m-%dT%H:%M:%S")
        except:
            return datetime.now()

    def _extract_severity(self, log_entry):
        """
        Extrait la sévérité depuis un log Juniper.
        Juniper peut encoder la sévérité sous la forme '<facility.severity>'
        Ex: '<local7.notice>' → on extrait 'notice' → converti en 5
        Si absent, on retourne 5 (notice) par défaut.
        """
        sev_match = re.search(r'<\w+\.(\w+)>', log_entry)
        if sev_match:
            return self._map_severity_to_int(sev_match.group(1))
        return 5   # Valeur par défaut : notice

    def _determine_event_type(self, event_tag, message):
        """
        Classifie l'événement à partir du tag Juniper (en majuscules).
        Les tags Juniper sont des constantes prédéfinies comme SNMP_TRAP_LINK_UP,
        UI_COMMIT, BGP_SESSION_ESTABLISHED, etc.

        Returns:
            str: Type d'événement normalisé
        """
        # ── Interface / Link (via SNMP traps ou tags directs) ────────────────
        if 'SNMP_TRAP_LINK_UP' in event_tag or 'LINK_UP' in event_tag:
            return 'INTERFACE_UP'
        elif 'SNMP_TRAP_LINK_DOWN' in event_tag or 'LINK_DOWN' in event_tag:
            return 'INTERFACE_DOWN'

        # ── Authentification ──────────────────────────────────────────────────
        if 'UI_LOGIN' in event_tag or 'LOGIN' in event_tag:
            if 'success' in message.lower() or 'logged in' in message.lower():
                return 'LOGIN_SUCCESS'
            return 'LOGIN_FAILURE'
        elif 'UI_LOGOUT' in event_tag or 'LOGOUT' in event_tag:
            return 'LOGOUT'

        # ── Configuration (commit = validation d'une config sur JunOS) ────────
        if 'UI_COMMIT' in event_tag or 'COMMIT' in event_tag:
            return 'CONFIG_CHANGE'
        elif 'UI_LOAD_JUNOS' in event_tag:
            return 'CONFIG_SAVED'

        # ── BGP (routage inter-AS) ────────────────────────────────────────────
        if 'BGP' in event_tag:
            if 'to Established' in message or ('up' in message.lower() and 'Established' not in message):
                return 'BGP_SESSION_UP'
            elif 'to Idle' in message or 'to Active' in message or 'down' in message.lower() or 'cleared' in message.lower():
                return 'BGP_SESSION_DOWN'
            return 'BGP_EVENT'

        # ── OSPF (routage intra-AS) ───────────────────────────────────────────
        if 'OSPF' in event_tag:
            if 'to Down' in message or 'to down' in message:
                return 'OSPF_NEIGHBOR_DOWN'
            elif 'to Full' in message or 'to full' in message:
                return 'OSPF_NEIGHBOR_UP'
            return 'OSPF_EVENT'

        # ── Châssis / Matériel (CHASSISD = daemon de surveillance du châssis) ─
        if 'CHASSIS' in event_tag or 'CHASSISD' in event_tag:
            if 'FAN' in message or 'fan' in message:
                if 'OK' in message or 'normal' in message.lower():
                    return 'SYSTEM_OK'
                return 'FAN_FAILURE'
            elif 'temperature' in message.lower() or 'TEMP' in message:
                return 'TEMPERATURE_ALERT'
            return 'SYSTEM_EVENT'

        # ── L2 : MAC flapping (un MAC se déplace trop vite entre ports) ───────
        if 'L2ALD_MAC_FLAP' in event_tag:
            return 'MAC_FLAP'

        # ── L2 : Table MAC pleine ─────────────────────────────────────────────
        if 'L2ALD_MAC_LIMIT_REACHED' in event_tag:
            return 'MAC_TABLE_FULL'

        # ── L2 : Changement d'état de port STP/RSTP ───────────────────────────
        if 'L2ALD_ST_CHNG_INFO' in event_tag:
            return 'STP_STATE_CHANGE'

        # ── Firewall : session refusée (RT = Real-Time monitoring) ────────────
        if 'RT_FLOW_SESSION_DENY' in event_tag:
            return 'FLOW_DENY'

        # ── 802.1X (authentification par port) ───────────────────────────────
        if 'DOT1X_AUTH_FAIL' in event_tag:
            return 'DOT1X_AUTH_FAIL'
        if 'DOT1X_AUTH_SUCCESS' in event_tag:
            return 'DOT1X_AUTH_SUCCESS'

        # ── NTP ───────────────────────────────────────────────────────────────
        if 'NTP_CLOCK_SYNC' in event_tag:
            return 'NTP_SYNC'

        # ── Démarrage système ─────────────────────────────────────────────────
        if 'SYSTEM_COLD_START' in event_tag or 'SYSTEM_WARM_START' in event_tag:
            return 'SYSTEM_BOOT'

        return 'UNKNOWN'

    def _parse_interface_event(self, message, parsed):
        """
        Extrait les détails d'un événement d'interface Juniper.
        Juniper utilise souvent l'ifIndex (numéro interne) plutôt que le nom.
        Ex: 'ifIndex 512' → interface = 'ifIndex_512'
        """
        # Chercher ifIndex (identifiant numérique de l'interface dans SNMP)
        ifindex_match = re.search(r'ifIndex\s+(\d+)', message)
        if ifindex_match:
            parsed['interface'] = f"ifIndex_{ifindex_match.group(1)}"
        else:
            # Sinon chercher le nom textuel de l'interface
            intf_match = re.search(self.patterns['interface'], message)
            if intf_match:
                parsed['interface'] = intf_match.group(1)

        # Statut déduit du type d'événement déjà classifié
        if parsed['event_type'] == 'INTERFACE_UP':
            parsed['status'] = 'up'
        elif parsed['event_type'] == 'INTERFACE_DOWN':
            parsed['status'] = 'down'

    def _parse_auth_event(self, message, parsed):
        """
        Extrait les détails d'un événement d'authentification :
        - Nom d'utilisateur
        - IP source de la connexion
        - Statut : 'success' ou 'failed'
        """
        user_match = re.search(r"[Uu]ser\s+['\"]?(\w+)['\"]?", message)
        if user_match:
            # Ne remplace le device que s'il est encore vide (le hostname est prioritaire)
            parsed['device'] = user_match.group(1) if not parsed.get('device') else parsed['device']

        ips = self._extract_ips(message)
        if ips:
            parsed['src_ip'] = ips[0]

        if 'success' in message.lower() or 'logged in' in message.lower():
            parsed['status'] = 'success'
        else:
            parsed['status'] = 'failed'

    def _parse_config_event(self, message, parsed):
        """
        Extrait les détails d'un événement de configuration.
        Sur Juniper, un commit = validation de la configuration en attente.
        """
        user_match = re.search(r"[Uu]ser\s+['\"]?(\w+)['\"]?", message)
        if user_match:
            parsed['device'] = user_match.group(1) if not parsed.get('device') else parsed['device']
        parsed['status'] = 'modified'

    def _parse_routing_event(self, message, parsed, protocol):
        """
        Extrait les détails d'un événement de routage BGP ou OSPF :
        - Protocole (BGP ou OSPF)
        - IP du peer/voisin
        - Statut 'up' ou 'down'

        Utilise l'event_type déjà calculé comme source de vérité pour le statut
        afin d'éviter les faux positifs (ex: 'Established' dans un message de DOWN).
        """
        if 'BGP' in protocol:
            parsed['protocol'] = 'BGP'
        elif 'OSPF' in protocol:
            parsed['protocol'] = 'OSPF'

        ips = self._extract_ips(message)
        if ips:
            parsed['dst_ip'] = ips[0]   # IP du peer BGP ou voisin OSPF

        # Priorité à l'event_type déjà classifié pour éviter les ambiguïtés
        event_type = parsed.get('event_type', '')
        if 'DOWN' in event_type or 'Idle' in message or 'to Active' in message:
            parsed['status'] = 'down'
        elif 'UP' in event_type or 'Established' in message or 'Full' in message:
            parsed['status'] = 'up'
        elif 'down' in message.lower():
            parsed['status'] = 'down'
        elif 'up' in message.lower():
            parsed['status'] = 'up'

    def _parse_system_event(self, message, parsed):
        """
        Extrait les détails d'un événement matériel (ventilateur ou température).
        - Ventilateur : statut 'ok' ou 'failed'
        - Température : statut 'temp_XXC' si valeur trouvée dans le message
        """
        if 'FAN' in message or 'fan' in message:
            if 'OK' in message or 'normal' in message.lower():
                parsed['status'] = 'ok'
            else:
                parsed['status'] = 'failed'
        elif 'temperature' in message.lower() or 'TEMP' in message:
            # Chercher la valeur numérique de la température
            temp_match = re.search(r'(\d+)\s*[°C]', message)
            if temp_match:
                parsed['status'] = f"temp_{temp_match.group(1)}C"
