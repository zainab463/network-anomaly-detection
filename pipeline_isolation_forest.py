#!/usr/bin/env python3
# -*- coding: utf-8 -*-

# ============================================================
# CE SCRIPT FAIT 3 CHOSES :
# 1. Lire et parser les fichiers de logs (.log)
# 2. Entraîner un modèle ML sur les logs NORMAUX
# 3. Tester le modèle sur des logs MIXTES (normal + anomalies)
# ============================================================

# --- IMPORTS : on charge les bibliothèques dont on a besoin ---
import re        # pour chercher des patterns dans du texte (regex)
import os        # pour accéder aux fichiers sur le disque
import joblib    # pour sauvegarder/charger le modèle ML
import numpy as np   # pour les calculs mathématiques sur des tableaux
import pandas as pd  # pour travailler avec des tableaux de données (comme Excel)
from datetime import datetime  # pour créer des objets date/heure

# sklearn = bibliothèque de Machine Learning
from sklearn.ensemble import IsolationForest          # le modèle qu'on utilise
from sklearn.preprocessing import LabelEncoder, MinMaxScaler  # pour préparer les données
from sklearn.metrics import classification_report, confusion_matrix, roc_auc_score  # pour évaluer le modèle

# =============================================================
#  SECTION 1 : CONFIGURATION (les paramètres du script)
# =============================================================

# Noms des fichiers de logs à lire 
NORMAL_LOG = "syslog_normal_50k.log"  
MIXED_LOG  = "syslog_mixed_50k.log"    

# Noms des fichiers de sortie (ce que le script va créer)
OUT_DIR             = "."                                            # dossier courant
OUT_CSV_NORMAL      = os.path.join(OUT_DIR, "parsed_normal.csv")    # logs normaux parsés
OUT_CSV_MIXED       = os.path.join(OUT_DIR, "parsed_mixed.csv")     # logs mixtes parsés
OUT_CSV_PREDICTIONS = os.path.join(OUT_DIR, "predictions_mixed.csv")# résultats des prédictions

# =============================================================
#  SECTION 2 : CONSTANTES (dictionnaires de référence)
# =============================================================

# Convertit les noms de mois anglais en chiffres
# Pourquoi ? Les logs Cisco écrivent "May 30" mais Python a besoin du chiffre 5
MONTHS = {
    "Jan":1, "Feb":2, "Mar":3, "Apr":4,  "May":5,  "Jun":6,
    "Jul":7, "Aug":8, "Sep":9, "Oct":10, "Nov":11, "Dec":12
}

# Liste des utilisateurs connus comme légitimes dans le réseau
# Si un log montre un utilisateur qui N'est PAS dans cette liste → suspect
KNOWN_USERS = {
    "admin", "netops", "sysadmin", "noc_operator",
    "backup_admin", "zainab", "monitoring", "console"
}

# Regex pour détecter si une IP est interne (réseau privé)
# 10.x.x.x  OU  172.16-31.x.x  OU  192.168.x.x → réseau interne
INTERNAL_NETS = re.compile(
    r"^(10\.|172\.(1[6-9]|2[0-9]|3[01])\.|192\.168\.)"
)

# Convertit le niveau de sévérité (texte) en nombre
# Plus le nombre est petit → plus c'est grave
# EMERG(0) > ALERT(1) > CRIT(2) > ERR(3) > WARNING(4) > NOTICE(5) > INFO(6) > DEBUG(7)
SEV_NUM = {
    "EMERG":0, "ALERT":1, "CRIT":2, "CRITICAL":2,
    "ERR":3,   "ERROR":3, "WARNING":4, "WARN":4,
    "NOTICE":5, "INFO":6, "DEBUG":7
}

# Donne un code numérique unique à chaque type d'événement
# Codes 0-14  → événements NORMAUX
# Codes 20-39 → événements ANOMALIES
EVENT_MAP = {
    "OSPF_ADJ_UP":0,    "BGP_UP":1,        "LINK_UP":2,
    "LOGIN_SUCCESS":3,  "CONFIG_SAVE":4,   "CMD_LOGGED":5,
    "NTP_SYNC":6,       "SNMP":7,          "VLAN_CREATE":8,
    "STP_FORWARD":9,    "LACP_JOIN":10,    "LLDP_ADD":11,
    "MAC_LEARN":12,     "SYSTEM_BOOT":13,  "OTHER_NORMAL":14,
    "OSPF_ADJ_DOWN":20, "BGP_DOWN":21,     "LINK_DOWN":22,
    "LOGIN_FAIL":23,    "ACL_DENY":24,     "CPU_HIGH":25,
    "MEM_HIGH":26,      "TEMP_HIGH":27,    "MAC_FLAP":28,
    "STP_TOPO":29,      "VLAN_DEL":30,     "PORT_VIOLATION":32,
    "FAN_FAIL":33,      "PWR_FAIL":34,     "FPC_FAIL":35,
    "ROUTE_LOOP":36,    "BPDU_GUARD":37,   "LLDP_LOST":38,
    "OTHER_ANOMALY":39,
}

# =============================================================
#  SECTION 3 : REGEX POUR DÉTECTER LES ANOMALIES
# =============================================================

# Cette grande expression régulière cherche des mots-clés d'anomalie dans le texte brut
# Si le texte contient UN de ces mots → c'est une anomalie
# Le | signifie OU    Le .* signifie "n'importe quels caractères"
ANOMALY_RE = re.compile(
    # Perte de voisin OSPF (protocole de routage)
    r"dead timer|hold timer|nbrdown|adjchg.*down|bgp.*down.*hold"
    # Perte de session BGP (autre protocole de routage)
    r"|established.*idle|peer.*idle|bgp.*reset"
    # Interface réseau qui tombe
    r"|link.*down|ifdown|if_state.*down|changed state to down|turned into down"
    # Échec d'authentification (tentative de connexion ratée)
    r"|auth.*fail|login.*fail|ssh.*fail|authentication failed|res=failed"
    # Paquet bloqué par une règle de sécurité (ACL)
    r"|acl.*denied|ipaccesslog.*denied|packet denied"
    # CPU surchargé
    r"|cpu.*exceed|cpuhog|cpu.*high|cputhd"
    # Mémoire saturée
    r"|mem.*exceed|mallocfail|memory.*high|memthd"
    # Température trop élevée (hardware)
    r"|temp.*high|temperature.*exceed|temp_high"
    # Instabilité de l'adresse MAC (flapping)
    r"|mac.*flap|macflap|mac_flap"
    # Problème de spanning tree (boucle réseau)
    r"|topology change|topotrap|topo_change|bpdu.*guard|errdisable"
    # VLAN supprimé
    r"|vlan.*delet|vlan.*\bdel\b"
    # Violation de sécurité sur un port
    r"|psecure_violation|port.*security.*violation|portsec"
    # Pannes matérielles
    r"|fan.*fail|fan_fail|power.*fail|pwr_fail|psu.*fail"
    # Autres problèmes graves
    r"|fpc.*detach|route.*loop|routing loop"
    r"|storm|kernel_memory_high|process.*aborted"
    r"|lldp.*lost|lldp_nb_lost|mac_limit|dot1x.*fail",
    re.IGNORECASE  # on ignore la différence majuscules/minuscules
)

# Liste des 15 colonnes qui seront passées au modèle ML
# Le modèle ne voit que ces 15 nombres par log, jamais le texte brut
FEATURE_COLS = [
    "severity_num",      # niveau de gravité (0=urgence, 7=debug)
    "vendor_enc",        # marque de l'équipement (cisco=0, juniper=1...)
    "devtype_enc",       # type d'appareil (router=0, switch=1)
    "host_enc",          # quel équipement spécifique (Router1=0, Switch2=1...)
    "hour_of_day",       # heure de l'événement (0-23)
    "day_of_week",       # jour de la semaine (0=lundi, 6=dimanche)
    "is_business_hours", # 1 si événement pendant heures de bureau (8h-18h), 0 sinon
    "ip_is_internal",    # 1 si IP source est interne, 0 si externe, 0.5 si inconnue
    "user_is_known",     # 1 si utilisateur connu, 0 si inconnu, 0.5 si absent
    "cpu_value",         # pourcentage CPU extrait du log (ex: 95 si "CPU 95%")
    "mem_value",         # pourcentage mémoire extrait du log
    "temp_value",        # température extraite du log
    "status_down",       # 1 si le log mentionne "down/failed/denied", 0 sinon
    "events_per_minute", # combien d'événements cet équipement a envoyé la dernière minute
    "delta_since_last",  # secondes écoulées depuis le dernier événement de cet équipement
]

# Certains types d'événements sont TOUJOURS des anomalies
# Pour ces types, on force la prédiction à "anomalie" sans même consulter le modèle ML
RULE_ANOMALIES = {
    "STP_TOPO",      # changement de topologie spanning tree
    "MAC_FLAP",      # instabilité MAC
    "LLDP_LOST",     # perte de voisin LLDP
    "ACL_DENY",      # paquet bloqué
    "VLAN_DEL",      # VLAN supprimé
    "PORT_VIOLATION",# violation de port
    "FAN_FAIL",      # panne ventilateur
    "PWR_FAIL",      # panne alimentation
    "FPC_FAIL",      # panne carte réseau
    "ROUTE_LOOP",    # boucle de routage
    "BPDU_GUARD",    # protection BPDU déclenchée
    "CPU_HIGH",      # CPU trop élevé
    "MEM_HIGH",      # mémoire trop élevée
    "TEMP_HIGH",     # température trop élevée
}


# =============================================================
#  SECTION 4 : FONCTIONS DE PARSING
#  (transformer une ligne de texte en données structurées)
# =============================================================

def detect_vendor(host, rest):
    """Détecte la marque de l'équipement réseau en analysant le format du log."""
    if "%%01" in rest:          # Huawei utilise ce préfixe
        return "Huawei"
    if "|" in rest and "[0]|" in rest:  # Aruba a ce format particulier
        return "Aruba"
    if re.search(r"\d+ \w+\[\d+\]:", rest):  # Juniper met le PID entre crochets
        return "Juniper"
    return "Cisco"  # par défaut si aucun autre format reconnu


def detect_device_type(host):
    """Devine si c'est un routeur ou un switch en regardant le nom de l'équipement."""
    h = host.lower()  # on met en minuscules pour comparer sans tenir compte de la casse
    # Si le nom contient un de ces mots → c'est un routeur
    if any(x in h for x in ["routeur", "router", "r1", "r2", "r3", "edge", "wan"]):
        return "router"
    return "switch"  # sinon → c'est un switch


def parse_severity(rest):
    """Extrait le niveau de sévérité selon le format du constructeur."""
    
    # Format Aruba : la sévérité est entre pipes |WARNING|
    m = re.search(r"\|([A-Z]+)\|", rest)
    if m:
        sev = m.group(1)  # on récupère ce qui est entre les pipes
        # Correction : si le log dit NOTICE mais parle d'une interface DOWN → on corrige vers ERR
        if sev in ("NOTICE", "INFO") and re.search(
                r"to DOWN|Neighbor Down|peer.*reset|hold_timer|dead timer", rest, re.IGNORECASE):
            return "ERR"
        return sev
    
    # Format Huawei : %%01MODULE/4/ (le chiffre après / est la sévérité)
    m = re.search(r"%%\d+\w+/(\d+)/", rest)
    if m:
        return {0:"EMERG", 1:"ALERT", 2:"CRIT", 3:"ERR",
                4:"WARNING", 5:"NOTICE", 6:"INFO", 7:"DEBUG"}.get(int(m.group(1)), "INFO")
    
    # Format Cisco : %FACILITY-5-MNEMONIC (le chiffre entre tirets est la sévérité)
    m = re.search(r"%\w+-(\d)-\w+", rest)
    if m:
        sev = {0:"EMERG", 1:"ALERT", 2:"CRIT", 3:"ERR",
               4:"WARNING", 5:"NOTICE", 6:"INFO", 7:"DEBUG"}.get(int(m.group(1)), "INFO")
        # Même correction que pour Aruba : NOTICE sur un événement DOWN → ERR
        if sev in ("NOTICE", "INFO") and re.search(
                r"to DOWN|Neighbor Down|peer.*reset|HOLD_TIMER|dead timer", rest, re.IGNORECASE):
            return "ERR"
        return sev
    
    # Si aucun format reconnu mais le texte parle d'erreur → WARNING par défaut
    if re.search(r"FAIL|DOWN|ERROR|HIGH|ABORT|CRASH", rest):
        return "WARNING"
    
    return "INFO"  # sévérité par défaut si on ne trouve rien


def parse_interface(rest):
    """Cherche le nom de l'interface réseau dans le texte du log."""
    
    # Liste de patterns à essayer dans l'ordre
    patterns = [
        r"Interface\s+([\w./\-]+)",          # "Interface GigabitEthernet0/1"
        r"on\s+([\w./\-]+)\s+(?:went|changed|from)",  # "on Gi0/1 went down"
        r"[Pp]ort\s+([\w./\-]+)",            # "Port 1/1/1"
        r"\b(ge-\d+/\d+/\d+|xe-\d+/\d+/\d+|et-\d+/\d+/\d+)\b",  # format Juniper ge-0/0/0
        r"\b(GigabitEthernet[\d/]+|FastEthernet[\d/]+|Serial[\d/]+)\b",  # format Cisco long
        r"\b(\d+/\d+/\d+)\b",               # format court 0/0/0
        r"\b(Eth-Trunk\d+|Port-channel\d+|lag\d+|ae\d+)\b",  # interfaces agrégées
        r"\b(Vlan(?:if)?\d+|irb\.\d+)\b",   # interfaces VLAN
        r"\b(Loopback\d+|LoopBack\d+)\b",   # interfaces loopback
    ]
    
    # Mots à ignorer : ce ne sont pas des noms d'interface
    skip = {"up", "down", "full", "loading", "init", "to", "in", "on", "of"}
    
    # On essaie chaque pattern jusqu'à en trouver un qui marche
    for p in patterns:
        m = re.search(p, rest, re.IGNORECASE)
        if m:
            iface = m.group(1)
            if iface.lower() not in skip:  # on vérifie que c'est pas un mot parasite
                return iface
    
    return ""  # aucune interface trouvée


def parse_ip(rest):
    """Cherche une adresse IP dans le texte du log."""
    
    # Trouve toutes les adresses au format X.X.X.X
    ips = re.findall(r"\b(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\b", rest)
    
    for ip in ips:
        # Ignore les adresses locales (127.x.x.x) et les adresses réseau (x.x.x.0)
        if not ip.startswith("127.") and not ip.endswith(".0"):
            return ip  # retourne la première IP valide trouvée
    
    return ""  # aucune IP valide trouvée


def parse_user(rest):
    """Cherche le nom d'utilisateur dans le texte du log."""
    
    patterns = [
        r"[Uu]ser[:\s]+['\"]?(\w+)['\"]?",  # "User: admin" ou "user 'admin'"
        r"user=(\w+)",                        # "user=admin"
        r"User '(\w+)'",                      # "User 'admin'"
        r"by\s+(\w+)\s+(?:via|from)",         # "by admin via SSH"
    ]
    
    # Mots à ignorer : ce sont des mots courants, pas des noms d'utilisateurs
    skip = {"auth", "logout", "login", "logged", "command",
            "the", "a", "in", "on", "of", "is", "has"}
    
    for p in patterns:
        m = re.search(p, rest)
        if m:
            u = m.group(1)
            if u.lower() not in skip:
                return u
    
    return ""  # aucun utilisateur trouvé


def parse_numeric(rest, pattern):
    """Extrait une valeur numérique (CPU%, mémoire%, température) du texte."""
    
    m = re.search(pattern, rest)
    if m:
        # Essaie tous les groupes capturés jusqu'à en trouver un qui se convertit en nombre
        for g in m.groups():
            if g:
                try:
                    return float(g)
                except Exception:
                    pass
    
    return 0.0  # retourne 0 si aucune valeur trouvée


def classify_event(rest):
    """
    Fonction principale : lit le texte brut et décide quel type d'événement c'est.
    Les tests sont dans l'ordre du plus grave au moins grave.
    """
    l = rest.lower()  # tout en minuscules pour faciliter la comparaison
    
    # --- ANOMALIES ---
    
    # Perte de voisin OSPF (protocole de routage interne)
    if re.search(r"dead timer|hold timer|nbrdown|adjchg.*down", l):
        return "OSPF_ADJ_DOWN" if "ospf" in l else "BGP_DOWN"
    
    # Perte de session BGP (protocole de routage entre AS)
    if re.search(r"established.*idle|bgp.*down.*hold|peer.*idle|bgp.*reset", l):
        return "BGP_DOWN"
    
    # Interface réseau qui tombe
    if re.search(r"link.*down|ifdown|if_state.*down|changed state to down|turned into down", l):
        return "LINK_DOWN"
    
    # Tentative de connexion échouée
    if re.search(r"auth.*fail|login.*fail|ssh.*fail|authentication failed|res=failed", l):
        return "LOGIN_FAIL"
    
    # Paquet bloqué par une ACL (règle de sécurité)
    if re.search(r"acl.*denied|ipaccesslog.*denied|packet denied", l):
        return "ACL_DENY"
    
    # CPU trop chargé
    if re.search(r"cpu.*exceed|cpuhog|cpu.*high|cputhd", l):
        return "CPU_HIGH"
    
    # Mémoire insuffisante
    if re.search(r"mem.*exceed|mallocfail|memory.*high|memthd", l):
        return "MEM_HIGH"
    
    # Température trop élevée
    if re.search(r"temp.*high|temperature.*exceed|temp_high", l):
        return "TEMP_HIGH"
    
    # Instabilité MAC (une adresse MAC apparaît sur plusieurs ports)
    if re.search(r"mac.*flap|macflap|mac_flap|mac.*limit", l):
        return "MAC_FLAP"
    
    # Problème spanning tree ou boucle réseau
    if re.search(r"topology change|topotrap|topo_change|bpdu.*guard|errdisable|storm", l):
        return "STP_TOPO"
    
    # VLAN supprimé
    if re.search(r"vlan.*delet|vlan.*\bdel\b", l):
        return "VLAN_DEL"
    
    # Violation de sécurité sur un port
    if re.search(r"psecure_violation|port.*security.*violation|portsec", l):
        return "PORT_VIOLATION"
    
    # Panne ventilateur
    if re.search(r"fan.*fail|fan_fail", l):
        return "FAN_FAIL"
    
    # Panne alimentation
    if re.search(r"power.*fail|pwr_fail|psu.*fail", l):
        return "PWR_FAIL"
    
    # Panne carte réseau (FPC = Flexible PIC Concentrator, terme Juniper)
    if re.search(r"fpc.*detach|fpc.*fail", l):
        return "FPC_FAIL"
    
    # Boucle de routage détectée
    if re.search(r"route.*loop|routing loop", l):
        return "ROUTE_LOOP"
    
    # Perte de voisin LLDP (protocole de découverte de voisins)
    if re.search(r"lldp.*lost|lldp_nb_lost", l):
        return "LLDP_LOST"
    
    # --- ÉVÉNEMENTS NORMAUX ---
    
    # Adjacence OSPF ou BGP rétablie
    if re.search(r"loading to full|nbrfull|full.*loading|adjchg.*full", l):
        return "OSPF_ADJ_UP" if "ospf" in l else "BGP_UP"
    
    # Session BGP établie
    if re.search(r"bgp.*established|peer.*established|state.*established", l):
        return "BGP_UP"
    
    # Interface qui remonte
    if re.search(r"link.*up\b|ifup|if_state.*up|changed state to up|turned into up", l):
        return "LINK_UP"
    
    # Connexion réussie
    if re.search(r"login.*success|auth.*success|ssh.*passed|res=success|shell_login", l):
        return "LOGIN_SUCCESS"
    
    # Configuration sauvegardée
    if re.search(r"cfg_save|config.*saved|write memory|copy running|configuration saved", l):
        return "CONFIG_SAVE"
    
    # Commande enregistrée dans les logs
    if re.search(r"cfglog_loggedcmd|commit operation|configuration committed", l):
        return "CMD_LOGGED"
    
    # Synchronisation NTP (horloge)
    if re.search(r"ntp.*sync|clock.*sync|synchronized", l):
        return "NTP_SYNC"
    
    # Message SNMP (supervision réseau)
    if re.search(r"snmp|coldstart|warmstart", l):
        return "SNMP"
    
    # VLAN créé
    if re.search(r"vlan.*creat|vlan.*active|vlan.*added", l):
        return "VLAN_CREATE"
    
    # Port en état forwarding (STP normal)
    if re.search(r"forwarding state|stp.*forward|st_chng.*forward", l):
        return "STP_FORWARD"
    
    # Port rejoint un agrégat LACP
    if re.search(r"lacp.*join|joined.*lag|joined.*trunk", l):
        return "LACP_JOIN"
    
    # Nouveau voisin LLDP découvert
    if re.search(r"lldp.*add|lldp.*neighbor.*add|lldp.*new", l):
        return "LLDP_ADD"
    
    # Nouvelle adresse MAC apprise
    if re.search(r"mac.*learn|mac_learn", l):
        return "MAC_LEARN"
    
    # Démarrage ou redémarrage de l'équipement
    if re.search(r"restart|reboot|boot|system.*start", l):
        return "SYSTEM_BOOT"
    
    # Aucun pattern reconnu → événement normal non classifié
    return "OTHER_NORMAL"


# =============================================================
#  SECTION 5 : CALCUL DES FEATURES TEMPORELLES
# =============================================================

def _compute_epm(host, dt, host_times):
    """
    Calcule combien d'événements cet équipement a envoyé dans la dernière minute.
    Une valeur élevée (ex: 50 logs/min) est suspect → possible anomalie.
    """
    if host_times is None:
        return 0.0
    
    from collections import deque
    # deque = file d'attente : on peut ajouter à droite et supprimer à gauche efficacement
    times = host_times.setdefault(host, deque())
    
    # Supprime les timestamps vieux de plus de 60 secondes
    while times and (dt - times[0]).total_seconds() > 60:
        times.popleft()
    
    count = len(times)  # nombre d'événements restants dans la fenêtre de 1 minute
    times.append(dt)    # ajoute l'événement actuel
    return float(count)


def _compute_delta(host, dt, host_last):
    """
    Calcule le temps (en secondes) depuis le dernier événement de cet équipement.
    Un silence soudain (grand delta) peut indiquer un équipement tombé.
    Des événements très rapprochés (petit delta) indiquent un problème actif.
    """
    if host_last is None:
        return 300.0  # valeur par défaut si pas de référence
    
    last = host_last.get(host)  # récupère le timestamp du dernier événement
    
    if last is None:
        delta = 300.0  # premier événement de cet équipement → pas de référence
    else:
        delta = min((dt - last).total_seconds(), 3600.0)  # max 1 heure pour éviter les valeurs aberrantes
    
    host_last[host] = dt  # mémorise cet événement comme "dernier"
    return float(delta)


# =============================================================
#  SECTION 6 : FONCTION PRINCIPALE DE PARSING D'UNE LIGNE
# =============================================================

def parse_line(line, label_anomaly=False, host_times=None, host_last=None):
    """
    Prend une ligne de log brute et retourne un dictionnaire avec tous les champs extraits.
    Retourne None si la ligne n'est pas reconnue.
    
    Exemple d'entrée :
    "May 30 14:23:05 Router1 %LINEPROTO-5-UPDOWN: Interface Gi0/1 changed state to down"
    
    Exemple de sortie :
    {"timestamp": "2026-05-30 14:23:05", "hostname": "Router1", "vendor": "Cisco",
     "event_type": "LINK_DOWN", "severity": "NOTICE", "interface": "Gi0/1", ...}
    """
    
    line = line.strip()  # supprime les espaces et sauts de ligne au début et à la fin
    if not line:
        return None  # ligne vide → on ignore
    
    # Extrait les composants du début de la ligne avec une regex
    # Format attendu : "May 30 14:23:05 Router1 <reste du message>"
    # \w{3} = 3 lettres (mois)   \d+ = chiffres (jour, heure, min, sec)   \S+ = hostname
    m = re.match(r"^(\w{3})\s+(\d+)\s+(\d+):(\d+):(\d+)\s+(\S+)\s+(.*)", line)
    if not m:
        return None  # la ligne ne correspond pas au format attendu
    
    # Récupère chaque groupe capturé par la regex
    mon_s, day, hour, minute, sec, host, rest = m.groups()
    
    month = MONTHS.get(mon_s, 1)  # convertit "May" → 5
    
    try:
        # Crée un objet datetime Python à partir des valeurs extraites
        dt = datetime(2026, month, int(day), int(hour), int(minute), int(sec))
    except ValueError:
        return None  # date invalide (ex: 30 février) → on ignore
    
    # --- Appel de toutes les fonctions d'extraction ---
    vendor      = detect_vendor(host, rest)    # "Cisco", "Juniper", "Huawei", "Aruba"
    device_type = detect_device_type(host)     # "router" ou "switch"
    severity    = parse_severity(rest)         # "ERR", "WARNING", "INFO", etc.
    interface   = parse_interface(rest)        # "GigabitEthernet0/1", "Fa0/0", etc.
    ip          = parse_ip(rest)              # adresse IP extraite du message
    user        = parse_user(rest)            # nom d'utilisateur extrait du message
    event_type  = classify_event(rest)        # "LINK_DOWN", "LOGIN_FAIL", etc.
    
    # Extraction des valeurs numériques (CPU, mémoire, température)
    # On essaie plusieurs patterns différents car chaque constructeur écrit différemment
    cpu_val = parse_numeric(rest,
        r"current=(\d+)%"           # "current=95%"
        r"|[Cc][Pp][Uu][^0-9]{0,40}?(\d+)\s*%"   # "CPU 95%"
        r"|utilization[^0-9]{0,20}?(\d+)\s*%"      # "utilization 95%"
        r"|cpuhog[^0-9]{0,20}?(\d+)\s*%"
        r"|cputhd[^0-9]{0,20}?(\d+)\s*%"
        r"|load[^0-9]{0,20}?(\d+)\s*%")
    
    mem_val = parse_numeric(rest,
        r"[Mm]em(?:ory)?[^0-9]{0,40}?(\d+)\s*%"  # "Memory 80%"
        r"|mem=(\d+)%"
        r"|memthd[^0-9]{0,20}?(\d+)\s*%"
        r"|[Mm]alloc[^0-9]{0,20}?(\d+)"
        r"|[Rr]am[^0-9]{0,20}?(\d+)\s*%"
        r"|heap[^0-9]{0,20}?(\d+)\s*%")
    
    temp_val = parse_numeric(rest,
        r"(\d+)\s*°?C\b"            # "45°C" ou "45C"
        r"|[Tt]emp(?:erature)?[^0-9]{0,20}?(\d+)"
        r"|TEMP[^0-9]{0,20}?(\d+)"
        r"|thermal[^0-9]{0,20}?(\d+)")
    
    # --- Calcul des features dérivées ---
    
    hour_of_day = dt.hour         # heure de 0 à 23
    day_of_week = dt.weekday()    # 0=lundi, 6=dimanche
    
    # 1 si l'événement se passe pendant les heures de bureau (8h-18h, lundi-vendredi)
    is_business_hours = 1 if (8 <= dt.hour <= 18 and dt.weekday() < 5) else 0
    
    # 1 si l'IP est dans un réseau privé, 0 si externe, 0.5 si aucune IP trouvée
    ip_is_internal = (1 if INTERNAL_NETS.match(ip) else 0) if ip else 0.5
    
    # 1 si l'utilisateur est dans la liste des utilisateurs connus, 0.5 si pas d'utilisateur
    user_is_known = (1 if user.lower() in KNOWN_USERS else 0) if user else 0.5
    
    # Convertit la sévérité texte en nombre (ERR → 3, WARNING → 4, etc.)
    sev_num = SEV_NUM.get(severity, 6)
    
    # Convertit le type d'événement en nombre (LINK_DOWN → 22, etc.)
    event_code = EVENT_MAP.get(event_type, 14)
    
    # 1 si le message contient des mots indiquant un état "down" ou "erreur"
    status_down = 1 if re.search(
        r"\b(down|Down|failed|denied|locked|Idle|error)\b", rest) else 0
    
    # Fréquence d'événements de cet équipement dans la dernière minute
    # Calculé en maintenant un historique des timestamps par équipement
    epm = _compute_epm(host, dt, host_times)
    
    # Temps depuis le dernier événement de cet équipement
    delta = _compute_delta(host, dt, host_last)
    
    # Si label_anomaly=True, on cherche si ce log est une vraie anomalie
    # (utilisé pour le fichier mixte qui a des vraies anomalies injectées)
    is_anomaly = 1 if (label_anomaly and ANOMALY_RE.search(rest)) else 0
    
    # Retourne toutes les informations extraites dans un dictionnaire
    return {
        "timestamp"        : dt.strftime("%Y-%m-%d %H:%M:%S"),  # date formatée
        "hostname"         : host,           # nom de l'équipement
        "vendor"           : vendor,         # marque (Cisco, Juniper, etc.)
        "device_type"      : device_type,    # type (router, switch)
        "severity"         : severity,       # niveau de gravité (texte)
        "event_type"       : event_type,     # type d'événement (LINK_DOWN, etc.)
        "interface"        : interface,      # interface réseau concernée
        "neighbor_ip"      : ip,             # adresse IP extraite
        "user"             : user,           # utilisateur extrait
        "severity_num"     : sev_num,        # sévérité en nombre (feature ML)
        "event_code"       : event_code,     # event_type en nombre (feature ML)
        "hour_of_day"      : hour_of_day,    # heure (feature ML)
        "day_of_week"      : day_of_week,    # jour de semaine (feature ML)
        "is_business_hours": is_business_hours,  # pendant heures de bureau ? (feature ML)
        "ip_is_internal"   : ip_is_internal, # IP interne ? (feature ML)
        "user_is_known"    : user_is_known,  # utilisateur connu ? (feature ML)
        "cpu_value"        : cpu_val,        # valeur CPU % (feature ML)
        "mem_value"        : mem_val,        # valeur mémoire % (feature ML)
        "temp_value"       : temp_val,       # température (feature ML)
        "status_down"      : status_down,    # état down/erreur ? (feature ML)
        "events_per_minute": epm,            # fréquence d'événements (feature ML)
        "delta_since_last" : delta,          # temps depuis dernier event (feature ML)
        "is_anomaly"       : is_anomaly,     # vraie étiquette (0=normal, 1=anomalie)
        "raw_message"      : line,           # ligne de log originale complète
    }


def parse_file(filepath, label_anomaly=False):
    """
    Lit un fichier de logs ligne par ligne et retourne un DataFrame pandas.
    label_anomaly=True → on cherche les vraies anomalies (pour le fichier mixte).
    """
    print(f"  Parsing : {os.path.basename(filepath)}")
    
    records = []  # liste qui va stocker tous les logs parsés
    errors  = 0   # compteur d'erreurs (lignes non reconnues)
    
    # Dictionnaires pour calculer events_per_minute et delta_since_last
    # Partagés entre toutes les lignes pour avoir un historique cumulatif
    host_times = {}  # {hostname: deque de timestamps}
    host_last  = {}  # {hostname: dernier timestamp}
    
    # Ouvre le fichier et lit chaque ligne
    with open(filepath, encoding="utf-8", errors="ignore") as f:
        for line in f:
            rec = parse_line(line, label_anomaly=label_anomaly,
                             host_times=host_times, host_last=host_last)
            if rec:
                records.append(rec)  # log parsé avec succès
            else:
                errors += 1          # ligne non reconnue
    
    # Convertit la liste de dictionnaires en tableau pandas (comme un Excel)
    df = pd.DataFrame(records)
    
    print(f"  -> {len(df):,} lignes parsees | {errors} erreurs")
    
    # Affiche les statistiques si on cherchait des anomalies
    if label_anomaly:
        n  = (df["is_anomaly"] == 0).sum()   # nombre de logs normaux
        an = (df["is_anomaly"] == 1).sum()   # nombre d'anomalies
        print(f"  -> Normaux : {n:,} | Anomalies : {an:,} ({an/len(df)*100:.1f}%)")
    
    return df  # retourne le tableau


# =============================================================
#  SECTION 7 : ENCODAGE ET NORMALISATION
#  (transformer les textes en nombres pour le ML)
# =============================================================

def fit_encoders(df_train):
    """
    Crée des encodeurs qui convertissent les textes en nombres.
    fit() = l'encodeur apprend le vocabulaire (toutes les valeurs possibles).
    """
    # LabelEncoder transforme : "cisco"→0, "juniper"→1, "huawei"→2, "aruba"→3
    le_vendor  = LabelEncoder().fit(df_train["vendor"].unique())
    le_devtype = LabelEncoder().fit(df_train["device_type"].unique())
    le_host    = LabelEncoder().fit(df_train["hostname"].unique())
    return le_vendor, le_devtype, le_host


def encode(df, le_vendor, le_devtype, le_host):
    """
    Applique les encodeurs sur un DataFrame.
    Si une valeur n'était pas dans le vocabulaire d'entraînement → on met la première valeur connue.
    """
    df = df.copy()  # on travaille sur une copie pour ne pas modifier l'original
    
    def safe_transform(le, col):
        known = set(le.classes_)  # ensemble des valeurs connues par l'encodeur
        # Remplace les valeurs inconnues par la première valeur connue
        df[col] = df[col].apply(lambda x: x if x in known else le.classes_[0])
        return le.transform(df[col])  # convertit les textes en nombres
    
    df["vendor_enc"]  = safe_transform(le_vendor,  "vendor")
    df["devtype_enc"] = safe_transform(le_devtype, "device_type")
    df["host_enc"]    = safe_transform(le_host,    "hostname")
    return df


def get_features(df, scaler=None, fit=False):
    """
    Extrait les 15 colonnes de features et les normalise entre 0 et 1.
    fit=True → on ajuste le scaler sur ces données (entraînement seulement).
    fit=False → on utilise un scaler déjà ajusté (test/inférence).
    
    IMPORTANT : on ne fait JAMAIS fit sur les données de test !
    Le scaler doit être ajusté uniquement sur les données d'entraînement.
    """
    X = df[FEATURE_COLS].values  # extrait les 15 colonnes comme tableau numpy
    
    if fit:
        scaler = MinMaxScaler()       # crée un normaliseur [0, 1]
        X = scaler.fit_transform(X)   # apprend les min/max ET normalise
    else:
        X = scaler.transform(X)       # utilise les min/max déjà appris → normalise
    
    return X, scaler  # retourne le tableau normalisé et le scaler


# =============================================================
#  SECTION 8 : FONCTION PRINCIPALE
# =============================================================

def main():
    
    print("\n  Isolation Forest — Detection d'anomalies syslog")
    print("  PHASE 1 : Train 80% normal + Validation 20% normal")
    print("  PHASE 2 : Appliquer le modele sur le fichier mixte\n")

    # =========================================================
    #  ÉTAPE 1 : PARSING DES FICHIERS
    # =========================================================
    
    print("  PARSING")
    
    # Parse le fichier de logs normaux (label_anomaly=False car il n'y a pas d'anomalies)
    df_normal = parse_file(NORMAL_LOG, label_anomaly=False)
    
    # Parse le fichier mixte (label_anomaly=True pour marquer les vraies anomalies)
    df_mixed  = parse_file(MIXED_LOG,  label_anomaly=True)
    
    # Sauvegarde les données parsées en CSV (utile pour vérification manuelle)
    df_normal.to_csv(OUT_CSV_NORMAL, index=False)
    df_mixed.to_csv(OUT_CSV_MIXED,   index=False)

    # =========================================================
    #  ÉTAPE 2 : PHASE 1 — ENTRAÎNEMENT SUR 80% DES LOGS NORMAUX
    # =========================================================
    
    print("  PHASE 1 — Apprentissage sur logs NORMAUX (80/20)")
    
    n_total = len(df_normal)
    n_train = int(n_total * 0.80)  # 80% pour entraîner
    n_val   = n_total - n_train    # 20% pour valider
    
    # .iloc[:n_train] = prend les n_train premières lignes
    # .iloc[n_train:] = prend tout ce qui vient après
    df_train = df_normal.iloc[:n_train].reset_index(drop=True)
    df_val   = df_normal.iloc[n_train:].reset_index(drop=True)
    
    print(f"  Train : {n_train:,} logs | Validation : {n_val:,} logs")
    
    # Crée les encodeurs en apprenant le vocabulaire sur les données d'entraînement
    le_vendor, le_devtype, le_host = fit_encoders(df_train)
    
    # Encode les textes en nombres pour le train ET la validation
    df_train_enc = encode(df_train, le_vendor, le_devtype, le_host)
    df_val_enc   = encode(df_val,   le_vendor, le_devtype, le_host)
    
    # Extrait et normalise les features
    # fit=True sur le train → le scaler apprend les min/max
    # fit=False sur la validation → utilise les min/max appris sur le train
    X_train, scaler = get_features(df_train_enc, fit=True)
    X_val,   _      = get_features(df_val_enc,   scaler=scaler)
    
    # Crée le modèle Isolation Forest
    model = IsolationForest(
        n_estimators=200,    # 200 arbres de décision aléatoires
        max_samples=1024,    # chaque arbre utilise 1024 échantillons aléatoires
        contamination=0.04,  # suppose que 4% des données sont des anomalies
        max_features=1.0,    # chaque arbre utilise toutes les features
        bootstrap=False,     # pas de rééchantillonnage avec remplacement
        random_state=42,     # graine aléatoire pour reproduire les mêmes résultats
        n_jobs=-1            # utilise tous les cœurs CPU disponibles
    )
    
    print("  Entrainement Isolation Forest...")
    model.fit(X_train)  # entraîne le modèle sur les données normales
    print("  Entrainement termine !")
    
    # Évalue sur la validation : le modèle doit peu faire d'erreurs sur du normal
    y_val_pred_raw = model.predict(X_val)   # retourne 1 (normal) ou -1 (anomalie)
    
    # Convertit en convention 0/1 : 0=normal, 1=anomalie
    y_val_pred = np.where(y_val_pred_raw == -1, 1, 0)
    
    faux_positifs = y_val_pred.sum()                          # nombre de logs normaux mal classés
    taux_fp       = faux_positifs / len(y_val_pred) * 100    # taux en pourcentage
    
    print(f"  Faux positifs sur validation : {faux_positifs} ({taux_fp:.2f}%) ")
    
    if taux_fp <= 5.0:
        print("  OK — Taux acceptable. On peut passer a la Phase 2.")
    else:
        print("  ATTENTION — Taux trop élevé. Ajuster contamination ou les features.")

    # =========================================================
    #  ÉTAPE 3 : PHASE 2 — TEST SUR LES LOGS MIXTES
    # =========================================================
    
    print("\n  PHASE 2 — Detection sur les logs MIXTES (normal + anomalies)")
    print("  Le modele ne connaît que le normal. Il signale tout ce qui s'en écarte.")
    
    # Encode et normalise les logs mixtes avec les MÊMES encodeurs et scaler que le train
    df_mixed_enc   = encode(df_mixed, le_vendor, le_devtype, le_host)
    X_mixed, _     = get_features(df_mixed_enc, scaler=scaler)  # fit=False → utilise le scaler existant
    
    # Applique le modèle sur les logs mixtes
    y_mixed_pred_raw = model.predict(X_mixed)            # 1 ou -1 pour chaque log
    y_mixed_pred     = np.where(y_mixed_pred_raw == -1, 1, 0)  # convertit en 0/1
    scores_mixed     = model.decision_function(X_mixed)  # score de confiance (négatif = anomalie)
    
    # Vraies étiquettes : 0=normal, 1=anomalie (extraites du fichier mixte)
    y_true_mixed = df_mixed["is_anomaly"].values
    
    # --- Couche de règles : on force certains types d'événements en anomalie ---
    # Le ML peut rater certaines anomalies "silencieuses" (peu fréquentes)
    # Pour ces types connus, on override la prédiction ML
    rule_flags   = df_mixed["event_type"].isin(RULE_ANOMALIES).values  # masque booléen
    y_mixed_pred = np.where(rule_flags, 1, y_mixed_pred)               # force à 1 si dans RULE_ANOMALIES
    # Ajuste aussi le score pour les cas forcés en anomalie (score < 0 = anomalie)
    scores_mixed = np.where(rule_flags & (scores_mixed >= 0), -0.30, scores_mixed)
    
    # --- Calcul de la matrice de confusion ---
    cm             = confusion_matrix(y_true_mixed, y_mixed_pred)
    tn, fp, fn, tp = cm.ravel()  # décompose en 4 valeurs
    # tn = vrais négatifs  (normaux bien classés)
    # fp = faux positifs   (normaux mal classés comme anomalies)
    # fn = faux négatifs   (anomalies non détectées)
    # tp = vrais positifs  (anomalies bien détectées)
    
    # Affiche les résultats
    print(f"\n  Matrice de confusion :")
    print(f"  TN={tn}  FP={fp}  FN={fn}  TP={tp}")
    print()
    print(classification_report(y_true_mixed, y_mixed_pred,
                                target_names=["Normal", "Anomalie"], digits=3))
    
    # Calcule les métriques manuellement
    prec = tp / (tp+fp) if (tp+fp) > 0 else 0  # parmi les détections, combien sont vraies ?
    rec  = tp / (tp+fn) if (tp+fn) > 0 else 0  # parmi les vraies anomalies, combien détectées ?
    f1   = 2*prec*rec / (prec+rec) if (prec+rec) > 0 else 0  # moyenne harmonique prec/recall
    
    try:
        # AUC-ROC : mesure la capacité de discrimination du modèle
        # 1.0 = parfait, 0.5 = aléatoire, < 0.5 = pire que le hasard
        auc = roc_auc_score(y_true_mixed, -scores_mixed)  # on inverse le signe car score Isolation Forest négatif = anomalie
        print(f"  AUC-ROC : {auc:.4f}")
    except Exception:
        pass
    
    print(f"  Precision : {prec:.4f}  |  Recall : {rec:.4f}  |  F1 : {f1:.4f}")
    
    # =========================================================
    #  ÉTAPE 4 : SAUVEGARDE DES PRÉDICTIONS EN CSV
    # =========================================================
    
    # Crée un DataFrame avec les prédictions pour analyse manuelle
    df_pred = df_mixed[["timestamp","hostname","vendor","device_type",
                         "event_type","severity","is_anomaly","raw_message"]].copy()
    
    df_pred["predicted_anomaly"] = y_mixed_pred   # prédiction du modèle (0 ou 1)
    df_pred["anomaly_score"]     = scores_mixed   # score de confiance
    
    # Étiquette chaque ligne : TP, TN, FP ou FN
    df_pred["result_type"] = np.select(
        [
            (y_mixed_pred==0) & (y_true_mixed==0),  # prédit normal,  réellement normal  → TN
            (y_mixed_pred==1) & (y_true_mixed==1),  # prédit anomalie, réellement anomalie → TP
            (y_mixed_pred==1) & (y_true_mixed==0),  # prédit anomalie, réellement normal  → FP
            (y_mixed_pred==0) & (y_true_mixed==1),  # prédit normal,  réellement anomalie → FN
        ],
        ["TN", "TP", "FP", "FN"],
        default="?"
    )
    
    df_pred.to_csv(OUT_CSV_PREDICTIONS, index=False)  # sauvegarde en CSV
    print(f"\n  Predictions sauvegardees : {OUT_CSV_PREDICTIONS}")
    
    # =========================================================
    #  ÉTAPE 5 : SAUVEGARDE DU MODÈLE ET DES TRANSFORMATEURS
    # =========================================================
    
    # On sauvegarde les 5 fichiers .pkl nécessaires pour predict_from_postgres.py
    # Sans eux, l'inférence en temps réel est impossible
    
    joblib.dump(model,      "model_isolation_forest.pkl")  # le modèle entraîné (200 arbres)
    joblib.dump(scaler,     "scaler.pkl")                  # le normaliseur [0,1]
    joblib.dump(le_vendor,  "le_vendor.pkl")               # encodeur des marques
    joblib.dump(le_devtype, "le_devtype.pkl")              # encodeur des types d'équipements
    joblib.dump(le_host,    "le_host.pkl")                 # encodeur des noms d'équipements
    
    print("\n  Modele sauvegarde :")
    print("  model_isolation_forest.pkl  → le modele (a charger avec joblib.load)")
    print("  scaler.pkl                  → la normalisation (obligatoire)")
    print("  le_vendor.pkl               → encodeur vendor")
    print("  le_devtype.pkl              → encodeur device_type")
    print("  le_host.pkl                 → encodeur hostname")
    print("\n  Ces 5 fichiers sont necessaires pour predict_from_postgres.py\n")


# Point d'entrée : exécuté uniquement si on lance ce script directement
# (pas si on l'importe depuis un autre script)
if __name__ == "__main__":
    main()