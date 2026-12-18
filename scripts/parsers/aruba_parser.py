"""
aruba_parser.py
Parser pour les logs Aruba/HP (ProCurve, ArubaOS-Switch).

Format typique d'un log Aruba :
  <189>Jan 15 10:30:45 Switch1 ports: port 1/1 is now on-line
  └pri┘└─── timestamp ───┘ └device┘ └module┘ └──────── message ────────┘

La sévérité est encodée dans la priorité syslog '<189>' :
  priority = facility * 8 + severity  →  severity = priority % 8
"""

import re
from datetime import datetime
from .base_parser import BaseParser


class ArubaParser(BaseParser):
    """Parser spécialisé pour les logs Aruba/HP ProCurve"""

    def __init__(self):
        super().__init__()
        self.vendor_name = "ARUBA"

        self.patterns = {
            # Format standard syslog Aruba avec priorité numérique :
            # "<priority>Mmm dd hh:mm:ss hostname module: message"
            # Ex: "<189>Jan 15 10:30:45 SW1 ports: port 1/1 is now on-line"
            'aruba_standard': r'^<(\d+)>(\w+\s+\d+\s+\d{2}:\d{2}:\d{2})\s+(\S+)\s+(\w+):\s*(.+)',

            # Format simplifié sans priorité ni timestamp :
            # "hostname module: message"
            'aruba_simple': r'^(\S+)\s+(\w+):\s*(.+)',

            # Détection d'adresse IPv4
            'ip_address': r'\b(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\b',

            # Numéro de port Aruba (ex: "port 1/1" ou "Port 24")
            'port': r'[Pp]ort\s+(\S+)',
        }

    def can_parse(self, log_entry):
        """
        Vérifie si ce log est un log Aruba/HP.
        Signatures Aruba reconnues :
          - Priorité syslog '<NNN>' en début de ligne
          - Mots-clés de modules Aruba : ports:, system:, FFI:, auth:
          - Processus Aruba : ops-lldpd, ops-lacpd, audispd
        """
        if not log_entry:
            return False

        return bool(
            re.match(r'^<\d+>', log_entry) or         # Format syslog standard avec priorité
            'ports:'    in log_entry.lower() or        # Module de gestion des ports
            'system:'   in log_entry.lower() or        # Module système
            'FFI:'      in log_entry         or        # Fast Fault Isolation (détection d'erreurs)
            'auth:'     in log_entry.lower() or        # Module d'authentification
            'ops-lldpd' in log_entry.lower() or        # Daemon LLDP
            'ops-lacpd' in log_entry.lower() or        # Daemon LACP
            'audispd'   in log_entry.lower()           # Daemon d'audit système
        )

    def parse(self, log_entry):
        """
        Parse une ligne de log Aruba/HP.

        Étapes :
          1. Essaie le format standard (avec <priority> et timestamp)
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
            # ── Format standard : <priority>timestamp hostname module: message ─
            std_match = re.search(self.patterns['aruba_standard'], log_entry)

            if std_match:
                priority, timestamp_str, device, module, message = std_match.groups()
                parsed['timestamp'] = self._parse_aruba_timestamp(timestamp_str)
                parsed['device']    = device
                # Convertir la priorité syslog en niveau de sévérité 0-7
                parsed['severity']  = self._priority_to_severity(int(priority))

            else:
                # ── Format simplifié : hostname module: message ───────────────
                simple_match = re.search(self.patterns['aruba_simple'], log_entry)
                if simple_match:
                    device, module, message = simple_match.groups()
                    parsed['device']    = device
                    parsed['timestamp'] = datetime.now()
                    parsed['severity']  = 5   # Notice par défaut
                else:
                    self.stats['failed'] += 1
                    return None

            # ── Classifier l'événement ────────────────────────────────────────
            event_type = self._determine_event_type(
                module  if 'module'  in locals() else '',
                message if 'message' in locals() else ''
            )
            parsed['event_type'] = event_type

            # ── Sous-parser selon le type d'événement ────────────────────────
            if 'INTERFACE' in event_type or 'PORT' in event_type:
                self._parse_port_event(message if 'message' in locals() else '', parsed)
            elif 'LOGIN' in event_type or 'AUTH' in event_type:
                self._parse_auth_event(message if 'message' in locals() else '', parsed)
            elif 'CONFIG' in event_type or 'SYSTEM' in event_type:
                self._parse_system_event(message if 'message' in locals() else '', parsed)
            elif 'STP' in event_type:
                self._parse_stp_event(message if 'message' in locals() else '', parsed)

            self.stats['parsed'] += 1
            return parsed

        except Exception as e:
            print(f"Erreur parsing Aruba: {e}")
            print(f"   Log: {log_entry[:100]}...")
            self.stats['failed'] += 1
            return None

    def _parse_aruba_timestamp(self, timestamp_str):
        """
        Convertit le timestamp Aruba 'Jan 15 10:30:45' en datetime.
        Comme Cisco, Aruba n'inclut pas l'année → on prend l'année courante.
        """
        try:
            current_year = datetime.now().year
            ts_with_year = f"{timestamp_str} {current_year}"
            return datetime.strptime(ts_with_year, "%b %d %H:%M:%S %Y")
        except:
            return datetime.now()

    def _priority_to_severity(self, priority):
        """
        Convertit la priorité syslog en niveau de sévérité (0-7).

        Norme syslog : priority = (facility × 8) + severity
        Donc : severity = priority % 8

        Ex: priority=189 → 189 % 8 = 5 (notice)
            priority=131 → 131 % 8 = 3 (error)
        """
        return priority % 8

    def _determine_event_type(self, module, message):
        """
        Classifie l'événement Aruba à partir du module et du message.

        Modules Aruba courants :
          ports   = gestion des ports physiques
          system  = événements système
          auth    = authentification
          stp     = Spanning Tree
          FFI     = Fast Fault Isolation (détection rapide de pannes)

        Returns:
            str: Type d'événement normalisé
        """
        # ── Ports / Interfaces (module 'ports' ou 'FFI') ──────────────────────
        # Aruba utilise 'on-line'/'off-line' plutôt que 'up'/'down'
        if module.lower() == 'ports' or 'FFI' in module:
            if 'on-line' in message.lower() or 'up' in message.lower():
                return 'INTERFACE_UP'
            elif 'off-line' in message.lower() or 'down' in message.lower():
                return 'INTERFACE_DOWN'
            elif 'excessive' in message.lower() or 'flapping' in message.lower():
                return 'INTERFACE_FLAPPING'   # Port qui monte/descend trop fréquemment
            return 'INTERFACE_STATUS'

        # ── Authentification (module 'auth') ──────────────────────────────────
        if module.lower() == 'auth':
            if 'logged in' in message.lower() or 'login' in message.lower():
                if 'fail' not in message.lower():
                    return 'LOGIN_SUCCESS'
                return 'LOGIN_FAILURE'
            elif 'logged out' in message.lower():
                return 'LOGOUT'
            return 'AUTHENTICATION'

        # ── Système (module 'system') ─────────────────────────────────────────
        # Ce module peut contenir plusieurs types d'événements très différents
        if module.lower() == 'system':
            msg = message.lower()
            if 'logged in' in msg or ('login' in msg and 'fail' not in msg):
                return 'LOGIN_SUCCESS'
            if 'logged out' in msg:
                return 'LOGOUT'
            if 'fail' in msg and ('login' in msg or 'auth' in msg):
                return 'LOGIN_FAILURE'
            if 'cpu' in msg or 'utilization' in msg:
                return 'CPU_HIGH'
            if 'memory' in msg or 'mem' in msg:
                return 'MEMORY_HIGH'
            if 'temperature' in msg or 'temp' in msg:
                return 'TEMPERATURE_ALERT'
            if 'reboot' in msg or 'restart' in msg or 'boot' in msg:
                return 'SYSTEM_BOOT'
            if 'config' in msg and 'save' in msg:
                return 'CONFIG_SAVED'
            if 'config' in msg:
                return 'CONFIG_CHANGE'
            return 'SYSTEM_EVENT'

        # ── Configuration (détectée via le contenu du message) ────────────────
        if 'config' in message.lower():
            if 'save' in message.lower():
                return 'CONFIG_SAVED'
            return 'CONFIG_CHANGE'

        # ── STP (Spanning Tree Protocol) ──────────────────────────────────────
        if module.lower() == 'stp' or 'spanning' in message.lower():
            return 'STP_TOPOLOGY_CHANGE'

        # ── VLAN ──────────────────────────────────────────────────────────────
        if 'vlan' in message.lower():
            if 'create' in message.lower():
                return 'VLAN_CREATED'
            elif 'delete' in message.lower():
                return 'VLAN_DELETED'
            return 'VLAN_CHANGE'

        # ── LLDP (découverte de voisins, via ops-lldpd) ───────────────────────
        if 'lldp' in module.lower():
            msg_lower = message.lower()
            if 'lost' in msg_lower or 'timeout' in msg_lower or 'timed out' in msg_lower:
                return 'LLDP_NEIGHBOR_LOST'
            return 'LLDP_NEIGHBOR_ADD'

        # ── LACP (agrégation de liens, via ops-lacpd) ─────────────────────────
        if 'lacp' in module.lower():
            msg_lower = message.lower()
            if 'join' in msg_lower or 'joined' in msg_lower or 'added' in msg_lower:
                return 'LACP_JOIN'
            if 'leave' in msg_lower or 'removed' in msg_lower:
                return 'LACP_LEAVE'
            return 'LACP_EVENT'

        # ── Audit système (audispd = audit dispatcher) ────────────────────────
        # Enregistre les connexions/déconnexions au niveau OS
        if 'audit' in module.lower() or 'audispd' in module.lower():
            msg_lower = message.lower()
            if 'logout' in msg_lower or 'session closed' in msg_lower or 'USER_LOGOUT' in message:
                return 'LOGOUT'
            if 'login' in msg_lower or 'session open' in msg_lower:
                return 'LOGIN_SUCCESS'
            return 'AUTHENTICATION'

        # ── Broadcast Storm (ops-switchd détecte les tempêtes de trafic) ──────
        if 'storm' in message.lower() or 'STORM_CONTROL' in message:
            return 'BROADCAST_STORM'

        return 'UNKNOWN'

    def _parse_port_event(self, message, parsed):
        """
        Extrait les détails d'un événement de port Aruba :
        - Numéro du port (ex: '1/1', '24')
        - Statut : 'up', 'down' ou 'flapping'

        Aruba utilise le terme 'port' plutôt qu'interface.
        """
        port_match = re.search(self.patterns['port'], message)
        if port_match:
            parsed['interface'] = f"Port{port_match.group(1)}"   # Ex: "Port1/1"

        if 'on-line' in message.lower() or 'up' in message.lower():
            parsed['status'] = 'up'
        elif 'off-line' in message.lower() or 'down' in message.lower():
            parsed['status'] = 'down'
        elif 'flapping' in message.lower() or 'excessive' in message.lower():
            parsed['status'] = 'flapping'   # Instabilité : le port monte/descend en boucle

    def _parse_auth_event(self, message, parsed):
        """
        Extrait les détails d'un événement d'authentification :
        - Nom d'utilisateur
        - IP source
        - Protocole : CONSOLE, TELNET ou SSH
        - Statut : 'success' ou 'failed'
        """
        user_match = re.search(r'[Uu]ser\s+(\w+)', message)
        if user_match:
            parsed['device'] = user_match.group(1) if not parsed.get('device') else parsed['device']

        ips = self._extract_ips(message)
        if ips:
            parsed['src_ip'] = ips[0]

        # Déterminer le vecteur d'accès
        if 'console' in message.lower():
            parsed['protocol'] = 'CONSOLE'
        elif 'telnet' in message.lower():
            parsed['protocol'] = 'TELNET'
        elif 'ssh' in message.lower():
            parsed['protocol'] = 'SSH'

        if 'success' in message.lower() or 'logged in' in message.lower():
            parsed['status'] = 'success'
        else:
            parsed['status'] = 'failed'

    def _parse_system_event(self, message, parsed):
        """
        Extrait les détails d'un événement système générique.
        - Statut : 'saved' si sauvegarde de config, sinon 'modified'
        """
        if 'save' in message.lower():
            parsed['status'] = 'saved'
        else:
            parsed['status'] = 'modified'

    def _parse_stp_event(self, message, parsed):
        """
        Extrait les détails d'un événement Spanning Tree :
        - Protocole = STP
        - Statut = 'topology_changed'
        - Port concerné si mentionné dans le message
        """
        parsed['protocol'] = 'STP'
        parsed['status']   = 'topology_changed'

        port_match = re.search(self.patterns['port'], message)
        if port_match:
            parsed['interface'] = f"Port{port_match.group(1)}"
