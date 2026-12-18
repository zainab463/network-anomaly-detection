"""
cisco_parser.py
Parser pour les logs Cisco (IOS, IOS-XE, NX-OS).

Format typique d'un log Cisco :
  Jan 15 10:30:45 Router1 %LINEPROTO-5-UPDOWN: Line protocol on Interface Gi0/1, changed state to up
  └─ timestamp ─┘ └device┘ └facility┘└sev┘└mnemonic┘ └─────────────── message ───────────────────┘

Correction appliquée : détection correcte UP vs DOWN pour OSPF/BGP/EIGRP
(un message "from FULL to DOWN" contient "FULL" qui matchait à tort comme UP)
"""

import re
from datetime import datetime
from .base_parser import BaseParser


class CiscoParser(BaseParser):
    """Parser spécialisé pour les logs Cisco"""

    def __init__(self):
        super().__init__()
        self.vendor_name = "CISCO"

        # Expressions régulières utilisées pour analyser les logs
        self.patterns = {
            # Signature Cisco minimale : %FACILITY-SEV-MNEMONIC: message
            'cisco_standard': r'%(\w+)-(\d+)-(\w+):\s*(.+)',

            # Format syslog complet avec timestamp et hostname en tête
            # Ex: "Jan 15 10:30:45 Router1 %LINEPROTO-5-UPDOWN: ..."
            'syslog_cisco':   r'^(\w+\s+\d+\s+\d{2}:\d{2}:\d{2})\s+(\S+)\s+%(\w+)-(\d+)-(\w+):\s*(.+)',

            # Détection d'une adresse IPv4
            'ip_address':     r'\b(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\b',

            # Détection d'un nom d'interface (ex: "Interface GigabitEthernet0/1")
            'interface':      r'(?:Interface|interface|Port|port)\s+(\S+)',
        }

        # Table de correspondance : facility Cisco → catégorie générique d'événement
        # Utilisée pour classifier le type d'événement de façon lisible
        self.facility_map = {
            'LINEPROTO':     'INTERFACE',
            'LINK':          'INTERFACE',
            'SYS':           'SYSTEM',
            'CONFIG':        'CONFIGURATION',
            'SEC_LOGIN':     'AUTHENTICATION',
            'SEC':           'SECURITY',
            'OSPF':          'ROUTING',
            'BGP':           'ROUTING',
            'EIGRP':         'ROUTING',
            'STP':           'SWITCHING',
            'SPANTREE':      'SWITCHING',
            'VLAN':          'VLAN',
            'PORT_SECURITY': 'SECURITY',
            'DHCP':          'DHCP',
            'CPU':           'SYSTEM',
            'MEMORY':        'SYSTEM',
            'PARSER':        'CONFIGURATION',
            'SNMP':          'SYSTEM',
            'NTP':           'SYSTEM',
            'STORM_CONTROL': 'SECURITY',
            'HSRP':          'ROUTING',
            'CDP':           'DISCOVERY',
            'DOT1X':         'SECURITY',
        }

    def can_parse(self, log_entry):
        """
        Vérifie si ce log est un log Cisco.
        La signature Cisco est toujours la présence de '%FACILITY-SEVERITY-MNEMONIC:'
        Ex: %LINEPROTO-5-UPDOWN: ou %BGP-3-NOTIFICATION:
        """
        if not log_entry:
            return False
        return bool(re.search(r'%\w+-\d+-\w+:', log_entry))

    def parse(self, log_entry):
        """
        Parse une ligne de log Cisco et remplit le dictionnaire de 13 champs.

        Étapes :
          1. Cherche le format complet (avec timestamp + hostname)
          2. Sinon cherche le format minimal (juste %FACILITY-SEV-MNEMONIC:)
          3. Extrait le device si absent
          4. Classifie l'event_type
          5. Appelle le sous-parser spécialisé selon le type d'événement

        Returns:
            dict ou None si le parsing a complètement échoué
        """
        self.stats['total'] += 1

        if not log_entry or not log_entry.strip():
            self.stats['failed'] += 1
            return None

        # Initialise le dictionnaire avec tous les champs à None
        parsed = self._create_parsed_dict()
        parsed['event'] = log_entry.strip()   # On garde toujours le log brut original

        try:
            # ── Étape 1 : essayer le format syslog complet ────────────────────
            # Ex: "Jan 15 10:30:45 Router1 %LINEPROTO-5-UPDOWN: ..."
            syslog_match = re.search(self.patterns['syslog_cisco'], log_entry)

            if syslog_match:
                # Déstructure les 6 groupes capturés par la regex
                timestamp_str, device, facility, severity, mnemonic, message = syslog_match.groups()
                parsed['timestamp'] = self._parse_cisco_timestamp(timestamp_str)
                parsed['device']    = device
                parsed['severity']  = int(severity)
                self._extract_device_ip(log_entry, parsed)   # Cherche l'IP de l'équipement
            else:
                # ── Étape 2 : format minimal sans timestamp ni hostname ────────
                cisco_match = re.search(self.patterns['cisco_standard'], log_entry)
                if not cisco_match:
                    self.stats['failed'] += 1
                    return None
                facility, severity, mnemonic, message = cisco_match.groups()
                parsed['severity']  = int(severity)
                parsed['timestamp'] = datetime.now()   # Pas de timestamp dans le log → heure actuelle

            # ── Étape 3 : extraire le device si toujours absent ──────────────
            if not parsed.get('device'):
                # Cas spécial : log de type "001: 10.0.0.1: *Jan 15 ..."
                device_match = re.search(r'\d+:\s+(\w[\w\-\.]+):\s+\*', log_entry)
                if device_match:
                    candidate = device_match.group(1)
                    if re.match(r'^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$', candidate):
                        # C'est une IP, pas un hostname → on la met dans device_ip
                        if not parsed.get('device_ip'):
                            parsed['device_ip'] = candidate
                        parts = log_entry.split()
                        if len(parts) >= 4:
                            parsed['device'] = parts[3].replace(':', '')
                    else:
                        parsed['device'] = candidate
                else:
                    # Fallback : prendre le 4e mot de la ligne comme hostname
                    parts = log_entry.split()
                    if len(parts) >= 4:
                        parsed['device'] = parts[3].replace(':', '')

            # ── Étape 4 : classifier l'événement ─────────────────────────────
            event_type = self._determine_event_type(facility, mnemonic, message)
            parsed['event_type'] = event_type

            # ── Étape 5 : sous-parser spécialisé selon le type ───────────────
            # Chaque type d'événement a sa propre logique d'extraction
            if 'INTERFACE' in event_type or 'LINK' in event_type:
                self._parse_interface_event(message, parsed)
            elif 'LOGIN' in event_type or 'AUTH' in event_type:
                self._parse_auth_event(message, parsed)
            elif 'ACL' in event_type or 'SECURITY' in event_type:
                self._parse_security_event(message, parsed)
            elif 'CONFIG' in event_type:
                self._parse_config_event(message, parsed)
            elif 'OSPF' in event_type or 'BGP' in event_type or 'EIGRP' in event_type:
                self._parse_routing_event(message, parsed, facility)
            elif 'STP' in event_type:
                self._parse_stp_event(message, parsed)
            elif 'VLAN' in event_type:
                self._parse_vlan_event(message, parsed)
            elif 'CPU' in event_type or 'MEMORY' in event_type:
                self._parse_system_event(message, parsed)
            elif 'DHCP' in event_type:
                self._parse_dhcp_event(message, parsed)

            self.stats['parsed'] += 1
            return parsed

        except Exception as e:
            print(f"Erreur parsing Cisco: {e}")
            print(f"   Log: {log_entry[:100]}...")
            self.stats['failed'] += 1
            return None

    def _parse_cisco_timestamp(self, timestamp_str):
        """
        Convertit le timestamp Cisco 'Jan 15 10:30:45' en datetime.
        Cisco n'inclut pas l'année → on prend l'année courante.
        """
        try:
            current_year = datetime.now().year
            ts_with_year = f"{timestamp_str} {current_year}"
            return datetime.strptime(ts_with_year, "%b %d %H:%M:%S %Y")
        except:
            return datetime.now()

    def _extract_device_ip(self, log_entry, parsed):
        """
        Cherche une IP juste après le timestamp dans le log.
        Exemple : '10:30:45 192.168.1.1 %OSPF-...' → device_ip = '192.168.1.1'
        """
        ip_match = re.search(r'\d{2}:\d{2}:\d{2}\s+(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})', log_entry)
        if ip_match:
            parsed['device_ip'] = ip_match.group(1)

    def _determine_event_type(self, facility, mnemonic, message):
        """
        Détermine le type d'événement à partir de la facility, du mnemonic et du message.

        CORRECTION CRITIQUE appliquée pour OSPF/BGP/EIGRP :
        Un message comme "from FULL to DOWN" contient le mot "FULL" qui matchait
        à tort la condition UP (via 'to full'). On vérifie maintenant DOWN EN PREMIER.

        Returns:
            str: Type d'événement ex: 'INTERFACE_DOWN', 'LOGIN_FAILURE', 'OSPF_NEIGHBOR_UP'...
        """
        msg_lower = message.lower()

        # ── Interfaces (LINEPROTO / LINK) ─────────────────────────────────────
        if facility in ['LINEPROTO', 'LINK']:
            if 'changed state to down' in msg_lower or 'is down' in msg_lower:
                return 'INTERFACE_DOWN'
            elif 'changed state to up' in msg_lower or 'is up' in msg_lower:
                return 'INTERFACE_UP'
            return 'INTERFACE_STATUS'

        # ── Authentification (SEC_LOGIN / LOGIN dans le mnemonic) ────────────
        if facility == 'SEC_LOGIN' or 'LOGIN' in mnemonic:
            if 'SUCCESS' in mnemonic or 'success' in msg_lower:
                return 'LOGIN_SUCCESS'
            elif 'FAIL' in mnemonic or 'fail' in msg_lower:
                return 'LOGIN_FAILURE'
            return 'AUTHENTICATION'

        # ── Configuration (CONFIG / SYS) ──────────────────────────────────────
        if facility in ['CONFIG', 'SYS'] or 'CONFIG' in mnemonic:
            if 'cpu' in msg_lower or 'cpuhog' in mnemonic.lower():
                return 'CPU_HIGH'
            if 'memory' in msg_lower or 'malloc' in mnemonic.lower():
                return 'MEMORY_HIGH'
            if 'save' in msg_lower:
                return 'CONFIG_SAVED'
            return 'CONFIG_CHANGE'

        # ── Commandes loggées (PARSER / CFGLOG) ───────────────────────────────
        if facility == 'PARSER' or 'CFGLOG' in mnemonic:
            if 'shutdown' in msg_lower and 'no shutdown' not in msg_lower:
                return 'CMD_SHUTDOWN'
            # Commandes VLAN via les logs de commandes
            if 'command:vlan ' in msg_lower or 'logged command:vlan ' in msg_lower:
                return 'VLAN_CREATED'
            if 'command:no vlan' in msg_lower or 'logged command:no vlan' in msg_lower:
                return 'VLAN_DELETED'
            return 'CONFIG_CHANGE'

        # ── Routage OSPF / BGP / EIGRP ────────────────────────────────────────
        # CORRECTION : on vérifie DOWN avant UP pour éviter les faux positifs
        # Ex: "from FULL to DOWN" → DOWN doit être détecté, pas FULL (qui évoque UP)
        if facility in ['OSPF', 'BGP', 'EIGRP']:
            down_patterns = [
                'to down', 'neighbor down', 'dead timer',
                'interface down', 'hold timer',
                'from established to idle', 'peer closed',
                'holding time expired', ' down',
            ]
            up_patterns = [
                'to full', 'loading done', 'to established',
                'neighbor up', 'new adjacency', '2way', 'to exchange', ' up',
            ]

            # Vérifier DOWN en premier (priorité)
            for p in down_patterns:
                if p in msg_lower:
                    return f'{facility}_NEIGHBOR_DOWN'

            # Puis vérifier UP
            for p in up_patterns:
                if p in msg_lower:
                    return f'{facility}_NEIGHBOR_UP'

            return f'{facility}_EVENT'

        # ── Spanning Tree (STP / SPANTREE) ────────────────────────────────────
        if facility in ['STP', 'SPANTREE'] or 'SPANNING' in mnemonic or 'TOPOLOGYCHANGE' in mnemonic or 'ERR_DISABLE' in mnemonic:
            if 'BLOCK_PVID_PEER' in mnemonic or 'pvid' in msg_lower or 'inconsistent' in msg_lower:
                return 'STP_PVID_MISMATCH'
            return 'STP_TOPOLOGY_CHANGE'

        # ── SNMP ──────────────────────────────────────────────────────────────
        if facility == 'SNMP':
            if 'cold' in msg_lower or 'COLDSTART' in mnemonic:
                return 'SNMP_COLDSTART'
            if 'warm' in msg_lower or 'WARMSTART' in mnemonic:
                return 'SNMP_WARMSTART'
            return 'SNMP_EVENT'

        # ── NTP ───────────────────────────────────────────────────────────────
        if facility == 'NTP' or 'CLOCKUPDATE' in mnemonic or 'SYNCSTATUS' in mnemonic:
            return 'NTP_SYNC'

        # ── Storm Control ─────────────────────────────────────────────────────
        if facility == 'STORM_CONTROL' or 'STORM' in mnemonic:
            return 'BROADCAST_STORM'

        # ── Port Security ─────────────────────────────────────────────────────
        if facility == 'PORT_SECURITY' or 'PSECURE' in mnemonic:
            return 'PORT_VIOLATION'

        # ── HSRP (redondance de passerelle) ───────────────────────────────────
        if facility == 'HSRP':
            return 'HSRP_STATECHANGE'

        # ── CDP (découverte de voisins Cisco) ─────────────────────────────────
        if facility == 'CDP':
            return 'CDP_NEIGHBOR'

        # ── 802.1X (authentification réseau par port) ─────────────────────────
        if facility == 'DOT1X':
            if 'fail' in msg_lower:
                return 'DOT1X_AUTH_FAIL'
            return 'DOT1X_AUTH_SUCCESS'

        # ── Environnement / Matériel (ventilateurs, température, alimentation) ─
        if facility in ['ENVMON', 'ENV', 'PLATFORM_ENV']:
            if 'fan' in msg_lower:
                return 'FAN_FAILURE'
            if 'temp' in msg_lower or 'temperature' in msg_lower:
                return 'TEMPERATURE_ALERT'
            if 'power' in msg_lower or 'psu' in msg_lower:
                return 'PWR_FAILURE'
            return 'SYSTEM_EVENT'

        # ── VLAN ──────────────────────────────────────────────────────────────
        if facility == 'VLAN':
            if 'create' in msg_lower:
                return 'VLAN_CREATED'
            elif 'delete' in msg_lower:
                return 'VLAN_DELETED'
            return 'VLAN_CHANGE'

        # ── Sécurité / ACL ────────────────────────────────────────────────────
        if facility == 'SEC' or 'SECURITY' in mnemonic or 'IPACCESSLOG' in mnemonic:
            if 'denied' in msg_lower:
                return 'ACL_DENY'
            elif 'permit' in msg_lower:
                return 'ACL_PERMIT'
            return 'SECURITY_EVENT'

        # ── CPU / Mémoire ─────────────────────────────────────────────────────
        if facility in ['CPU', 'MEMORY'] or (facility == 'SYS' and (
                'cpu' in msg_lower or 'memory' in msg_lower or 'mem' in msg_lower)):
            if 'cpu' in msg_lower:
                return 'CPU_HIGH'
            elif 'memory' in msg_lower or 'mem' in msg_lower:
                return 'MEMORY_HIGH'
            return 'SYSTEM_EVENT'

        if facility == 'SYS':
            if 'reboot' in msg_lower or 'restart' in msg_lower:
                return 'SYSTEM_REBOOT'
            return 'SYSTEM_EVENT'

        # ── DHCP ──────────────────────────────────────────────────────────────
        if facility == 'DHCP':
            return 'DHCP_EVENT'

        return 'UNKNOWN'   # Aucune catégorie reconnue

    def _parse_interface_event(self, message, parsed):
        """
        Extrait les détails d'un événement d'interface :
        - Nom de l'interface (ex: GigabitEthernet0/1)
        - Statut : 'up' ou 'down'
        """
        intf_match = re.search(self.patterns['interface'], message)
        if intf_match:
            parsed['interface'] = intf_match.group(1)
        msg_lower = message.lower()
        if 'changed state to up' in msg_lower or 'is up' in msg_lower:
            parsed['status'] = 'up'
        elif 'changed state to down' in msg_lower or 'is down' in msg_lower:
            parsed['status'] = 'down'

    def _parse_auth_event(self, message, parsed):
        """
        Extrait les détails d'un événement d'authentification :
        - Nom d'utilisateur
        - IP source de la connexion
        - Statut : 'success' ou 'failed'
        - Protocole utilisé : SSH, TELNET ou CONSOLE
        """
        user_match = re.search(r'[Uu]ser[:\s]+[\'"]?(\w+)[\'"]?', message)
        if user_match and not parsed.get('device'):
            parsed['device'] = user_match.group(1)
        ips = self._extract_ips(message)
        if ips:
            parsed['src_ip'] = ips[0]
        msg_lower = message.lower()
        if 'success' in msg_lower:
            parsed['status'] = 'success'
        elif 'fail' in msg_lower:
            parsed['status'] = 'failed'
        if 'SSH' in message or 'ssh' in message:
            parsed['protocol'] = 'SSH'
        elif 'telnet' in msg_lower:
            parsed['protocol'] = 'TELNET'
        elif 'console' in msg_lower:
            parsed['protocol'] = 'CONSOLE'

    def _parse_security_event(self, message, parsed):
        """
        Extrait les détails d'un événement de sécurité (ACL deny/permit) :
        - IP source et IP destination depuis le message
        - Protocole : TCP, UDP, ICMP ou GRE
        - Statut : 'denied' ou 'permitted'
        """
        ips = self._extract_ips(message)
        if len(ips) >= 2:
            parsed['src_ip'] = ips[0]   # 1ère IP = source
            parsed['dst_ip'] = ips[1]   # 2ème IP = destination
        for proto in ['TCP', 'UDP', 'ICMP', 'GRE']:
            if proto in message:
                parsed['protocol'] = proto
                break
        if 'denied' in message.lower():
            parsed['status'] = 'denied'
        elif 'permit' in message.lower():
            parsed['status'] = 'permitted'

    def _parse_config_event(self, message, parsed):
        """
        Extrait les détails d'un événement de configuration :
        - Qui a fait la modification (ex: 'by admin')
        - Via quel accès : CONSOLE ou SSH
        - Statut : 'shutdown' si une interface a été désactivée, sinon 'modified'
        """
        user_match = re.search(r'by\s+(\w+)', message)
        if user_match and not parsed.get('device'):
            parsed['device'] = user_match.group(1)
        if 'console' in message.lower():
            parsed['protocol'] = 'CONSOLE'
        elif 'vty' in message.lower() or 'SSH' in message:
            parsed['protocol'] = 'SSH'
        if 'shutdown' in message.lower() and 'no shutdown' not in message.lower():
            parsed['status'] = 'shutdown'
        else:
            parsed['status'] = 'modified'

    def _parse_routing_event(self, message, parsed, protocol):
        """
        Extrait les détails d'un événement de routage OSPF/BGP/EIGRP :
        - Protocole de routage
        - IP du voisin (neighbor)
        - Interface concernée
        - Statut : 'up' ou 'down'

        CORRECTION : on vérifie DOWN avant UP pour éviter les faux positifs
        (même logique que dans _determine_event_type).
        """
        parsed['protocol'] = protocol

        ips = self._extract_ips(message)
        if ips:
            parsed['dst_ip'] = ips[0]   # IP du voisin BGP/OSPF

        # Chercher l'interface dans "on <interface>"
        intf_match = re.search(r'on\s+(\S+)', message)
        if intf_match:
            iface = intf_match.group(1)
            if iface.lower() not in ('the', 'a', 'an'):   # Exclure les faux positifs grammaticaux
                parsed['interface'] = iface

        msg_lower = message.lower()
        down_patterns = ['to down', 'neighbor down', 'dead timer',
                         'interface down', 'hold timer', 'peer closed']
        up_patterns   = ['to full', 'loading done', 'to established',
                         'new adjacency', '2way', 'to exchange']

        # DOWN prioritaire sur UP
        for p in down_patterns:
            if p in msg_lower:
                parsed['status'] = 'down'
                return
        for p in up_patterns:
            if p in msg_lower:
                parsed['status'] = 'up'
                return

        parsed['status'] = 'unknown'

    def _parse_stp_event(self, message, parsed):
        """
        Extrait les détails d'un événement Spanning Tree :
        - Protocole = STP
        - Statut = 'topology_changed'
        - VLAN concerné si mentionné
        """
        parsed['protocol'] = 'STP'
        parsed['status']   = 'topology_changed'
        vlan_match = re.search(r'VLAN\s*(\d+)', message)
        if vlan_match:
            parsed['interface'] = f"VLAN{vlan_match.group(1)}"

    def _parse_vlan_event(self, message, parsed):
        """
        Extrait les détails d'un événement VLAN :
        - Numéro du VLAN
        - Statut : 'created' ou 'deleted'
        """
        vlan_match = re.search(r'VLAN\s*(\d+)', message)
        if vlan_match:
            parsed['interface'] = f"VLAN{vlan_match.group(1)}"
        if 'create' in message.lower():
            parsed['status'] = 'created'
        elif 'delete' in message.lower():
            parsed['status'] = 'deleted'

    def _parse_system_event(self, message, parsed):
        """
        Extrait les détails d'un événement système (CPU ou mémoire) :
        - Cherche un pourcentage dans le message (ex: '95%')
        - Stocke dans status sous la forme 'cpu_95%' ou 'memory_80%'
        """
        pct_match = re.search(r'(\d+)%', message)
        if pct_match:
            value = int(pct_match.group(1))
            if 'CPU' in message or 'cpu' in message:
                parsed['status'] = f"cpu_{value}%"
            elif 'memory' in message.lower():
                parsed['status'] = f"memory_{value}%"

    def _parse_dhcp_event(self, message, parsed):
        """
        Extrait les détails d'un événement DHCP :
        - Protocole = DHCP
        - IP assignée ou demandée (première IP trouvée dans le message)
        """
        parsed['protocol'] = 'DHCP'
        ips = self._extract_ips(message)
        if ips:
            parsed['dst_ip'] = ips[0]
