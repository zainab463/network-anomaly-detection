"""
huawei_parser.py
Parser pour les logs Huawei (système VRP - Versatile Routing Platform).

Format typique d'un log Huawei :
  Jan 15 10:30:45 2024 Switch1 %%01IFNET/4/LINK_STATE(l): GigabitEthernet0/0/1 link status is Up.
  └─── timestamp ────┘ └device┘ └mod_num┘└module┘└sev┘└──event──┘  └────────── message ──────────┘

La signature Huawei est toujours '%%MODULE/SEVERITY/EVENT'.
Le double '%' distingue Huawei de Cisco (qui utilise un seul '%').
"""

import re
from datetime import datetime
from .base_parser import BaseParser


class HuaweiParser(BaseParser):
    """Parser spécialisé pour les logs Huawei VRP"""

    def __init__(self):
        super().__init__()
        self.vendor_name = "HUAWEI"

        self.patterns = {
            # Format standard complet :
            # "Mmm dd hh:mm:ss yyyy hostname %%NNmodule/severity/EVENT[(tag)]: message"
            # Ex: "Jan 15 10:30:45 2024 SW1 %%01IFNET/4/LINK_STATE(l): Gi0/0/1 is Up."
            'huawei_standard': r'^(\w+\s+\d+\s+\d{2}:\d{2}:\d{2})\s+(\d{4})\s+(\S+)\s+%%(\d+)(\w+)/(\d+)/(\w+)(?:\(\w+\))?:\s*(.+)',

            # Format simplifié (sans timestamp ni hostname) :
            # "%%NNmodule/severity/EVENT: message"
            'huawei_simple': r'%%(\d+)(\w+)/(\d+)/(\w+):\s*(.+)',

            # Détection d'adresse IPv4
            'ip_address': r'\b(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\b',

            # Détection des interfaces Huawei (GigabitEthernet, Eth-Trunk, Vlanif...)
            'interface': r'(?:GigabitEthernet|Ethernet|Eth-Trunk|Vlanif)(\S+)',
        }

    def can_parse(self, log_entry):
        """
        Vérifie si ce log est un log Huawei.
        La signature Huawei est la présence de '%%MODULE/SEVERITY/EVENT'.
        Le double '%' est exclusif à Huawei VRP.
        """
        if not log_entry:
            return False
        return bool(re.search(r'%%\d+\w+/\d+/\w+', log_entry))

    def parse(self, log_entry):
        """
        Parse une ligne de log Huawei.

        Étapes :
          1. Essaie le format standard (avec timestamp et hostname)
          2. Sinon essaie le format simplifié
          3. Classifie l'événement
          4. Appelle le sous-parser spécialisé

        Returns:
            dict ou None si échec
        """
        self.stats['total'] += 1

        if not log_entry or not log_entry.strip():
            self.stats['failed'] += 1
            return None

        parsed = self._create_parsed_dict()
        parsed['event'] = log_entry.strip()   # Log brut conservé

        try:
            # ── Format standard : timestamp + hostname en tête ────────────────
            std_match = re.search(self.patterns['huawei_standard'], log_entry)

            if std_match:
                # Huawei sépare date et année : "Jan 15 10:30:45" + "2024"
                ts_str, year, device, mod_num, module, severity, event, message = std_match.groups()
                parsed['timestamp'] = self._parse_huawei_timestamp(f"{ts_str} {year}")
                parsed['device']   = device
                parsed['severity'] = int(severity)

            else:
                # ── Format simplifié : juste %%MODULE/SEV/EVENT: message ──────
                simple_match = re.search(self.patterns['huawei_simple'], log_entry)
                if simple_match:
                    mod_num, module, severity, event, message = simple_match.groups()
                    parsed['severity']  = int(severity)
                    parsed['timestamp'] = datetime.now()
                else:
                    self.stats['failed'] += 1
                    return None

            # ── Classifier l'événement ────────────────────────────────────────
            event_type = self._determine_event_type(
                module  if 'module'  in locals() else '',
                event   if 'event'   in locals() else '',
                message if 'message' in locals() else ''
            )
            parsed['event_type'] = event_type

            # ── Sous-parser selon le type d'événement ────────────────────────
            if 'INTERFACE' in event_type or 'LINK' in event_type:
                self._parse_interface_event(message if 'message' in locals() else '', parsed)
            elif 'LOGIN' in event_type or 'AUTH' in event_type:
                self._parse_auth_event(message if 'message' in locals() else '', parsed)
            elif 'CONFIG' in event_type:
                self._parse_config_event(message if 'message' in locals() else '', parsed)
            elif 'OSPF' in event_type or 'BGP' in event_type:
                self._parse_routing_event(message if 'message' in locals() else '', parsed, event_type)
            elif 'VLAN' in event_type:
                self._parse_vlan_event(message if 'message' in locals() else '', parsed)

            self.stats['parsed'] += 1
            return parsed

        except Exception as e:
            print(f"Erreur parsing Huawei: {e}")
            print(f"   Log: {log_entry[:100]}...")
            self.stats['failed'] += 1
            return None

    def _parse_huawei_timestamp(self, timestamp_str):
        """
        Convertit le timestamp Huawei en datetime.
        Format Huawei : "Jan 15 10:30:45 2024" (date + heure + année séparés)
        """
        try:
            return datetime.strptime(timestamp_str, "%b %d %H:%M:%S %Y")
        except:
            return datetime.now()

    def _determine_event_type(self, module, event, message):
        """
        Classifie l'événement Huawei à partir du module, de l'event et du message.

        Le module dans les logs Huawei correspond au sous-système concerné :
          IFNET = réseau/interfaces, SSH/TELNET/AAA = authentification,
          OSPF/BGP = routage, VLAN/L2IF = couche 2, DEVM = matériel, etc.

        Returns:
            str: Type d'événement normalisé
        """
        # ── Interfaces (IFNET = Interface NETwork) ────────────────────────────
        if module == 'IFNET' or 'LINK_STATE' in event:
            if 'Up' in message or 'up' in message:
                return 'INTERFACE_UP'
            elif 'Down' in message or 'down' in message:
                return 'INTERFACE_DOWN'
            return 'INTERFACE_STATUS'

        # ── Authentification (SSH, TELNET, AAA = Authentication Authorization Accounting) ──
        if module == 'SSH' or module == 'TELNET' or module == 'AAA':
            if 'login' in message.lower():
                if 'success' in message.lower():
                    return 'LOGIN_SUCCESS'
                return 'LOGIN_FAILURE'
            elif 'logout' in message.lower():
                return 'LOGOUT'
            return 'AUTHENTICATION'

        # ── Configuration (CFM = Configuration File Manager) ─────────────────
        if module == 'CFM' or 'CFG' in event:
            if 'save' in message.lower():
                return 'CONFIG_SAVED'
            return 'CONFIG_CHANGE'

        # ── Routage OSPF ──────────────────────────────────────────────────────
        if module == 'OSPF':
            if 'up' in message.lower() or 'Full' in message:
                return 'OSPF_NEIGHBOR_UP'
            elif 'down' in message.lower():
                return 'OSPF_NEIGHBOR_DOWN'
            return 'OSPF_EVENT'

        # ── Routage BGP ───────────────────────────────────────────────────────
        if module == 'BGP':
            if 'Established' in message or 'up' in message.lower():
                return 'BGP_SESSION_UP'
            elif 'down' in message.lower():
                return 'BGP_SESSION_DOWN'
            return 'BGP_EVENT'

        # ── VLAN / L2IF (couche 2, agrégation de liens) ───────────────────────
        if module == 'VLAN' or 'L2IF' in module:
            if 'create' in message.lower():
                return 'VLAN_CREATED'
            elif 'delete' in message.lower():
                return 'VLAN_DELETED'
            return 'VLAN_CHANGE'

        # ── Matériel (DEVM = Device Management, SOCKET = gestion bas niveau) ──
        if module in ('DEVM', 'SOCKET'):
            msg_lower = message.lower()
            if 'fan' in msg_lower or 'FAN_FAIL' in event:
                return 'FAN_FAILURE'
            if 'temp' in msg_lower or 'temperature' in msg_lower or 'TEMP_HIGH' in event:
                return 'TEMPERATURE_ALERT'
            if 'power' in msg_lower or 'psu' in msg_lower or 'PWR_FAIL' in event:
                return 'PWR_FAILURE'
            if 'cpu' in msg_lower or 'CPU' in message:
                return 'CPU_HIGH'
            if 'memory' in msg_lower:
                return 'MEMORY_HIGH'
            return 'SYSTEM_EVENT'

        # ── Shell (accès ligne de commande directe) ───────────────────────────
        if module == 'SHELL':
            if 'logout' in message.lower() or 'SHELL_LOGOUT' in event:
                return 'LOGOUT'
            return 'LOGIN_SUCCESS'

        # ── LLDP (Link Layer Discovery Protocol, découverte de voisins) ───────
        if module == 'LLDP':
            if 'lost' in message.lower() or 'timeout' in message.lower() or 'LLDP_NB_LOST' in event:
                return 'LLDP_NEIGHBOR_LOST'
            return 'LLDP_NEIGHBOR_ADD'

        # ── Storm Control (protection contre les tempêtes de broadcast) ────────
        if module == 'STORM' or 'STORM' in event:
            return 'BROADCAST_STORM'

        # ── MAC Flapping (une adresse MAC se déplace trop vite entre ports) ───
        if module == 'L2FWD' or 'MAC_FLAP' in event:
            return 'MAC_FLAP'

        # ── Port Security (violation de sécurité sur un port) ─────────────────
        if module == 'PORTSEC' or 'PORTSEC_VIOLATION' in event:
            return 'PORT_VIOLATION'

        # ── SYSLOG : seuils CPU/mémoire ───────────────────────────────────────
        if module == 'SYSLOG':
            msg_lower = message.lower()
            if 'cpu' in msg_lower or 'CPUTHD' in event:
                return 'CPU_HIGH'
            if 'memory' in msg_lower or 'mem' in msg_lower or 'MEMTHD' in event:
                return 'MEMORY_HIGH'
            return 'SYSTEM_EVENT'

        # ── 802.1X (authentification réseau par port) ─────────────────────────
        if module == 'DOT1X':
            if 'fail' in message.lower() or 'DOT1X_AUTH_FAIL' in event:
                return 'DOT1X_AUTH_FAIL'
            return 'DOT1X_AUTH_SUCCESS'

        # ── LACP (Link Aggregation Control Protocol, agrégation de liens) ─────
        if module == 'LACP':
            if 'join' in message.lower() or 'added' in message.lower():
                return 'LACP_JOIN'
            if 'leave' in message.lower() or 'removed' in message.lower():
                return 'LACP_LEAVE'
            return 'LACP_EVENT'

        # ── SNMP ──────────────────────────────────────────────────────────────
        if module == 'SNMP':
            if 'cold' in message.lower() or 'SNMP_COLDSTART' in event:
                return 'SNMP_COLDSTART'
            if 'warm' in message.lower() or 'SNMP_WARMSTART' in event:
                return 'SNMP_WARMSTART'
            return 'SNMP_EVENT'

        # ── RM (Route Manager) ────────────────────────────────────────────────
        if module == 'RM':
            return 'SYSTEM_EVENT'

        # ── SYS (événements système génériques) ───────────────────────────────
        if module == 'SYS':
            if 'reboot' in message.lower() or 'SYSTEM_REBOOT' in event:
                return 'SYSTEM_REBOOT'
            return 'SYSTEM_EVENT'

        return 'UNKNOWN'

    def _parse_interface_event(self, message, parsed):
        """
        Extrait les détails d'un événement d'interface Huawei.
        - Cherche le nom complet de l'interface (GigabitEthernet0/0/1, Eth-Trunk1, etc.)
        - Détermine le statut : 'up' ou 'down'

        Note : Huawei utilise un format d'interface avec 3 niveaux (slot/carte/port)
        Ex: GigabitEthernet0/0/1
        """
        intf_match = re.search(self.patterns['interface'], message)
        if intf_match:
            parsed['interface'] = intf_match.group(0)   # Nom complet, ex: "GigabitEthernet0/0/1"

        # Huawei écrit 'Up' avec majuscule, pas 'up'
        if 'Up' in message:
            parsed['status'] = 'up'
        elif 'Down' in message:
            parsed['status'] = 'down'

    def _parse_auth_event(self, message, parsed):
        """
        Extrait les détails d'un événement d'authentification :
        - Nom d'utilisateur
        - IP source
        - Protocole : SSH ou TELNET
        - Statut : 'success' ou 'failed'
        """
        user_match = re.search(r'[Uu]ser\s+(\w+)', message)
        if user_match:
            parsed['device'] = user_match.group(1) if not parsed.get('device') else parsed['device']

        ips = self._extract_ips(message)
        if ips:
            parsed['src_ip'] = ips[0]

        if 'SSH' in message:
            parsed['protocol'] = 'SSH'
        elif 'TELNET' in message or 'Telnet' in message:
            parsed['protocol'] = 'TELNET'

        if 'success' in message.lower():
            parsed['status'] = 'success'
        else:
            parsed['status'] = 'failed'

    def _parse_config_event(self, message, parsed):
        """
        Extrait les détails d'un événement de configuration :
        - Qui a modifié la config
        - Statut : 'saved' si sauvegarde, sinon 'modified'
        """
        user_match = re.search(r'[Uu]ser\s+(\w+)', message)
        if user_match:
            parsed['device'] = user_match.group(1) if not parsed.get('device') else parsed['device']

        if 'save' in message.lower():
            parsed['status'] = 'saved'
        else:
            parsed['status'] = 'modified'

    def _parse_routing_event(self, message, parsed, protocol):
        """
        Extrait les détails d'un événement de routage OSPF ou BGP :
        - Protocole
        - IP du voisin (neighbor/peer)
        - Statut : 'up' ou 'down'

        Utilise l'event_type comme source de vérité prioritaire pour le statut
        afin d'éviter les ambiguïtés (ex: 'Established' dans un message DOWN).
        """
        if 'OSPF' in protocol:
            parsed['protocol'] = 'OSPF'
        elif 'BGP' in protocol:
            parsed['protocol'] = 'BGP'

        ips = self._extract_ips(message)
        if ips:
            parsed['dst_ip'] = ips[0]   # IP du voisin

        # Priorité à l'event_type déjà calculé
        event_type = parsed.get('event_type', '')
        if 'DOWN' in event_type:
            parsed['status'] = 'down'
            return
        elif 'UP' in event_type:
            parsed['status'] = 'up'
            return

        # Fallback : analyser le message si l'event_type n'est pas assez précis
        if 'Full' in message or 'Established' in message or 'up' in message.lower():
            parsed['status'] = 'up'
        elif 'down' in message.lower():
            parsed['status'] = 'down'

    def _parse_vlan_event(self, message, parsed):
        """
        Extrait les détails d'un événement VLAN :
        - Numéro du VLAN (stocké dans le champ 'interface' par convention)
        - Statut : 'created' ou 'deleted'
        """
        vlan_match = re.search(r'VLAN\s*(\d+)', message)
        if vlan_match:
            parsed['interface'] = f"VLAN{vlan_match.group(1)}"

        if 'create' in message.lower():
            parsed['status'] = 'created'
        elif 'delete' in message.lower():
            parsed['status'] = 'deleted'
