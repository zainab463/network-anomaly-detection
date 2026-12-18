#!/usr/bin/env python3
# -*- coding: utf-8 -*-

# =============================================================
# predict_from_postgres.py
# Cerveau temps réel du système de détection d'anomalies.
#
# CE SCRIPT FAIT 3 CHOSES EN PRODUCTION :
#   1. Se connecte à PostgreSQL et lit les logs non encore analysés
#   2. Applique le modèle ML (chargé depuis les .pkl) sur chaque log
#   3. Écrit le résultat (is_anomaly, anomaly_score) dans la base
#
# Il tourne en boucle infinie toutes les 30 secondes.
#
# DIFFÉRENCE avec pipeline_isolation_forest.py :
#   pipeline_isolation_forest.py → ENTRAÎNE le modèle sur des fichiers .log
#   predict_from_postgres.py     → UTILISE le modèle entraîné sur la BDD
#
# Pipeline global :
#   log_monitor_realtime.py   → insère dans raw_logs + logs (analyzed=False)
#          ↓
#   predict_from_postgres.py  → lit logs (analyzed=False), prédit, met à jour
#          ↓
#   chatbot/app.py            → lit les résultats (is_anomaly=True) pour alertes
# =============================================================


# ==============================================================
# IMPORTS
# ==============================================================

import re           # chercher des patterns dans le texte brut des logs (CPU%, IP...)
import sys          # manipuler le chemin Python (pour trouver config_reader dans scripts/)
import os           # construire des chemins de fichiers portables
import time         # mettre le script en pause entre deux cycles (POLL_INTERVAL)
import joblib       # charger/sauvegarder les fichiers .pkl (modèle, scaler, encodeurs)
import numpy as np  # opérations sur tableaux (utilisé implicitement par sklearn)
import pandas as pd # créer le DataFrame de features avant de passer au modèle ML
import psycopg2                 # driver PostgreSQL pour Python
import psycopg2.extras          # RealDictCursor (résultats en dict) + execute_batch (UPDATE groupé)
from datetime import datetime   # manipuler les timestamps des logs
from collections import deque as _deque  # file d'attente FIFO efficace pour events_per_minute

# Ajoute le dossier "scripts/" au chemin Python pour trouver config_reader.py
# os.path.abspath(__file__) → chemin absolu de CE fichier
# os.path.dirname(...)      → son dossier parent
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "scripts"))
from config_reader import ConfigReader   # lit config/db_config.ini (host, port, user, password...)


# ==============================================================
# SECTION 1 — CONFIGURATION
# Chargement des credentials depuis db_config.ini.
# Centralisé ici pour ne jamais écrire le mot de passe en dur dans le code.
# ==============================================================

_cfg      = ConfigReader()
_db       = _cfg.get_db_config()          # retourne un dict avec host, port, database, user, password

# DB_CONFIG est passé directement à psycopg2.connect(**DB_CONFIG)
DB_CONFIG = {
    "host"    : _db["host"],
    "port"    : _db["port"],
    "dbname"  : _db["database"],   # psycopg2 attend "dbname", pas "database"
    "user"    : _db["user"],
    "password": _db["password"],
}

# Chemins vers les 5 fichiers .pkl produits par pipeline_isolation_forest.py.
# Ces fichiers sont la mémoire du training — sans eux, rien ne fonctionne.
MODEL_PKL  = "model_isolation_forest.pkl"  # le modèle Isolation Forest entraîné
SCALER_PKL = "scaler.pkl"                  # MinMaxScaler : ramène chaque feature dans [0, 1]
LE_VENDOR  = "le_vendor.pkl"               # LabelEncoder vendor  : "Cisco"→0, "Juniper"→1...
LE_DEVTYPE = "le_devtype.pkl"              # LabelEncoder device_type : "router"→0, "switch"→1
LE_HOST    = "le_host.pkl"                 # LabelEncoder hostname : "Router1"→0, "Switch2"→1...

# Paramètres de la boucle infinie
POLL_INTERVAL = 30    # secondes d'attente quand il n'y a plus de logs à analyser
BATCH_SIZE    = 500   # nombre maximum de logs traités par cycle (évite surcharge mémoire)


# ==============================================================
# SECTION 2 — MÉMOIRE FRÉQUENTIELLE GLOBALE
# Ces deux dictionnaires survivent entre les batches (variables globales).
# Ils permettent de calculer des features temporelles cohérentes :
#
#   events_per_minute : combien de logs cet équipement a envoyé dans la dernière minute ?
#                       → un pic soudain est suspect (flooding, boucle de logs...)
#
#   delta_since_last  : combien de secondes depuis le dernier log de cet équipement ?
#                       → un équipement silencieux depuis longtemps puis soudainement actif est suspect
#
# Identiques aux features calculées dans pipeline_isolation_forest.py.
# ==============================================================

_host_times: dict = {}  # {hostname: deque de timestamps récents (< 60s)}
_host_last:  dict = {}  # {hostname: datetime du dernier log traité}


# ==============================================================
# SECTION 3 — CONSTANTES
# Identiques à pipeline_isolation_forest.py pour garantir la cohérence
# entre l'entraînement (offline) et la production (temps réel).
# Si on modifie ces constantes sans ré-entraîner → les prédictions deviennent fausses.
# ==============================================================

# Utilisateurs légitimes du réseau.
# user_is_known = 1 si l'utilisateur est dans cette liste,
#               = 0 si inconnu (potentiellement suspect),
#               = 0.5 si le log ne mentionne pas d'utilisateur
KNOWN_USERS = {
    "admin", "netops", "sysadmin", "noc_operator",
    "backup_admin", "zainab", "monitoring", "console"
}

# Regex qui reconnaît les plages d'IP privées (RFC 1918) :
#   10.0.0.0/8       → 10.x.x.x
#   172.16.0.0/12    → 172.16.x.x à 172.31.x.x
#   192.168.0.0/16   → 192.168.x.x
# ip_is_internal = 1 si IP interne (normale),
#                = 0 si IP externe (suspecte dans un log réseau interne),
#                = 0.5 si pas d'IP dans le log
INTERNAL_NETS = re.compile(
    r"^(10\.|172\.(1[6-9]|2[0-9]|3[01])\.|192\.168\.)"
)

# Traduit event_type (texte en base) en code numérique.
# Contient les noms du training ET les aliases des parsers réels
# car la base peut stocker "OSPF_NEIGHBOR_DOWN" alors que le training
# a appris "OSPF_ADJ_DOWN" → les deux doivent pointer vers le même code (20).
#
# Codes 0-14  = événements normaux
# Codes 20-39 = événements anormaux
#
# Note : event_code n'est PAS une feature ML directe — c'est pour le stockage
# et la lisibilité. Ce qui compte pour le ML c'est status_down, severity_num, etc.
EVENT_MAP = {
    # ── Événements normaux (codes 0-14) ──────────────────────────────────────
    "OSPF_ADJ_UP":0,        "BGP_UP":1,             "LINK_UP":2,
    "LOGIN_SUCCESS":3,      "CONFIG_SAVE":4,         "CMD_LOGGED":5,
    "NTP_SYNC":6,           "SNMP":7,                "VLAN_CREATE":8,
    "STP_FORWARD":9,        "LACP_JOIN":10,          "LLDP_ADD":11,
    "MAC_LEARN":12,         "SYSTEM_BOOT":13,        "OTHER_NORMAL":14,
    # Aliases parsers → codes normaux (même événement, nom différent en base)
    "INTERFACE_UP":2,       "INTERFACE_STATUS":14,
    "OSPF_NEIGHBOR_UP":0,   "BGP_NEIGHBOR_UP":1,     "BGP_SESSION_UP":1,
    "OSPF_EVENT":14,        "BGP_EVENT":14,          "EIGRP_EVENT":14,
    "CONFIG_CHANGE":5,      "CONFIG_SAVED":4,
    "LOGOUT":14,            "AUTHENTICATION":14,
    "DOT1X_AUTH_SUCCESS":3,
    "SNMP_COLDSTART":7,     "SNMP_WARMSTART":7,      "SNMP_EVENT":7,
    "NTP_CLOCK_SYNC":6,
    "VLAN_CREATED":8,       "VLAN_CHANGE":14,
    "STP_STATE_CHANGE":9,
    "LACP_EVENT":14,
    "LLDP_NEIGHBOR_ADD":11,
    "SYSTEM_REBOOT":13,     "SYSTEM_EVENT":14,       "SYSTEM_OK":14,
    "SYSTEM_COLDSTART":13,
    "CDP_NEIGHBOR":14,      "HSRP_STATECHANGE":14,
    "ACL_PERMIT":14,        "SECURITY_EVENT":14,
    "DHCP_EVENT":14,        "UNKNOWN":14,
    # ── Événements anormaux (codes 20-39) ────────────────────────────────────
    "OSPF_ADJ_DOWN":20,     "BGP_DOWN":21,
    "LOGIN_FAIL":23,        "ACL_DENY":24,           "CPU_HIGH":25,
    "MEM_HIGH":26,          "TEMP_HIGH":27,          "MAC_FLAP":28,
    "STP_TOPO":29,          "VLAN_DEL":30,
    "PORT_VIOLATION":32,    "FAN_FAIL":33,           "PWR_FAIL":34,
    "FPC_FAIL":35,          "ROUTE_LOOP":36,         "BPDU_GUARD":37,
    "OTHER_ANOMALY":39,
    # Aliases parsers → codes anormaux
    "OSPF_NEIGHBOR_DOWN":20,
    "BGP_NEIGHBOR_DOWN":21, "BGP_SESSION_DOWN":21,
    "MEMORY_HIGH":26,
    "TEMPERATURE_ALERT":27,
    "LOGIN_FAILURE":23,
    "FAN_FAILURE":33,       "PWR_FAILURE":34,
    "STP_TOPOLOGY_CHANGE":29, "STP_PVID_MISMATCH":29,
    "VLAN_DELETED":30,
    "BROADCAST_STORM":29,
    "MAC_TABLE_FULL":28,
    "LLDP_NEIGHBOR_LOST":38,
    "LACP_LEAVE":39,
    "FLOW_DENY":24,
}

# Normalise les noms de vendors depuis la base vers le format qu'a appris le LabelEncoder.
# La base stocke "CISCO" (majuscules), mais le training a appris "Cisco" (casse mixte).
# Sans cette normalisation → LabelEncoder lève une erreur sur les valeurs inconnues.
VENDOR_MAP = {
    "CISCO":"Cisco",    "cisco":"Cisco",    "Cisco":"Cisco",
    "JUNIPER":"Juniper","juniper":"Juniper","Juniper":"Juniper",
    "HUAWEI":"Huawei",  "huawei":"Huawei",  "Huawei":"Huawei",
    "ARUBA":"Aruba",    "aruba":"Aruba",    "Aruba":"Aruba",
}

# Les 15 features passées au modèle ML — ordre IDENTIQUE au training.
# L'ordre est critique : le scaler a appris les min/max de chaque colonne
# dans cet ordre exact. Un ordre différent → normalisation incorrecte → mauvaises prédictions.
FEATURE_COLS = [
    "severity_num",       # gravité syslog (0=critique, 7=debug)
    "vendor_enc",         # vendor encodé numériquement (Cisco=0, Juniper=1...)
    "devtype_enc",        # type d'équipement encodé (router=0, switch=1)
    "host_enc",           # hostname encodé numériquement
    "hour_of_day",        # heure de l'événement (0-23) → les attaques sont souvent la nuit
    "day_of_week",        # jour de la semaine (0=lundi, 6=dimanche)
    "is_business_hours",  # 1 si lundi-vendredi 8h-18h, 0 sinon
    "ip_is_internal",     # 1=IP interne, 0=IP externe (suspecte), 0.5=pas d'IP
    "user_is_known",      # 1=user connu, 0=inconnu (suspect), 0.5=pas de user
    "cpu_value",          # pourcentage CPU extrait du texte brut (0-100)
    "mem_value",          # pourcentage mémoire extrait du texte brut (0-100)
    "temp_value",         # température en °C extraite du texte brut
    "status_down",        # 1 si le statut contient down/fail/denied, 0 sinon
    "events_per_minute",  # fréquence des logs de cet équipement (dernière minute)
    "delta_since_last",   # secondes depuis le log précédent du même équipement
]

# Événements toujours forcés en anomalie, QUEL QUE SOIT le résultat du ML.
# Ces event_types sont si graves qu'on ne fait pas confiance au ML seul :
# FAN_FAILURE, VLAN_DELETED, ACL_DENY, etc. sont des incidents avérés.
# Cette liste double (noms training + noms parsers) couvre tous les cas stockés en base.
RULE_ANOMALIES = {
    # Noms utilisés dans pipeline_isolation_forest.py (training)
    "STP_TOPO",        "MAC_FLAP",       "LLDP_LOST",
    "ACL_DENY",        "VLAN_DEL",       "PORT_VIOLATION",
    "FAN_FAIL",        "PWR_FAIL",       "FPC_FAIL",
    "ROUTE_LOOP",      "BPDU_GUARD",
    "CPU_HIGH",        "MEM_HIGH",       "TEMP_HIGH",
    # Aliases tels que stockés en base par les parsers vendor
    "FAN_FAILURE",     "PWR_FAILURE",    "MEMORY_HIGH",
    "TEMPERATURE_ALERT",
    "STP_TOPOLOGY_CHANGE", "STP_PVID_MISMATCH",
    "VLAN_DELETED",    "BROADCAST_STORM",
    "LLDP_NEIGHBOR_LOST", "MAC_TABLE_FULL",
    "FLOW_DENY",
}


# ==============================================================
# SECTION 4 — FONCTIONS D'EXTRACTION
# Extraient des informations spécifiques du texte brut du log (colonne "event").
# Identiques aux fonctions de pipeline_isolation_forest.py pour garantir
# la cohérence entre training et production.
# ==============================================================

def extract_user(event_text):
    """
    Extrait le nom d'utilisateur depuis le texte brut d'un log.
    Utilisé pour calculer la feature user_is_known.

    Stratégie : essaie plusieurs patterns regex dans l'ordre.
    Filtre les faux positifs (mots communs comme "auth", "logged", etc.)
    grâce à la liste 'skip'.

    Exemples :
      "Login Success [user: admin] from ..."  → "admin"
      "User 'netops' requested commit"        → "netops"
      "configured by admin via SSH"           → "admin"
      "port 1/1 is now on-line"               → "" (pas d'utilisateur)

    Args:
        event_text (str): Texte brut du log (colonne "event" en base)

    Returns:
        str: Nom d'utilisateur ou chaîne vide si non trouvé
    """
    if not event_text:
        return ""

    # Mots à ignorer même s'ils matchent un pattern "user"
    # (ce sont des mots courants, pas des noms d'utilisateurs)
    skip = {"auth","logout","login","logged","command",
            "the","a","in","on","of","is","has"}

    # Essaie les patterns dans l'ordre, retourne au premier match valide
    for p in [
        r"[Uu]ser[:\s]+['\"]?(\w+)['\"]?",   # "user: admin" ou "User 'admin'"
        r"user=(\w+)",                          # "user=netops" (format Aruba/syslog)
        r"User '(\w+)'",                        # "User 'sysadmin'" (format Juniper)
        r"by\s+(\w+)\s+(?:via|from)"           # "configured by admin via SSH"
    ]:
        m = re.search(p, event_text)
        if m and m.group(1).lower() not in skip:
            return m.group(1)   # Retourne le premier match non filtré
    return ""


def extract_num(text, pattern):
    """
    Extrait une valeur numérique (CPU%, mémoire%, température) depuis un texte.
    Utilisé pour calculer les features cpu_value, mem_value, temp_value.

    Gère les patterns avec plusieurs groupes de capture alternatifs
    (la regex essaie plusieurs formats et retourne le premier qui matche).

    Exemples :
      "CPU utilization 95%"     → 95.0
      "current=78%"             → 78.0
      "temperature: 42°C"       → 42.0
      "port 1/1 is now on-line" → 0.0 (aucun nombre pertinent)

    Args:
        text (str):    Texte brut du log
        pattern (str): Expression régulière avec groupes de capture

    Returns:
        float: Valeur extraite, ou 0.0 si rien trouvé
    """
    if not text:
        return 0.0
    m = re.search(pattern, text)
    if m:
        # Parcourt tous les groupes de capture et retourne le premier non vide
        for g in m.groups():
            if g:
                try:
                    return float(g)
                except Exception:
                    pass   # Groupe capturé mais non convertible → on continue
    return 0.0


# ==============================================================
# SECTION 5 — CONSTRUCTION DES FEATURES
# Transforme une ligne de la table "logs" en dictionnaire de 15 features.
# Équivalent de parse_line() dans pipeline_isolation_forest.py,
# adapté pour lire depuis PostgreSQL au lieu d'un fichier .log.
#
# Avantage par rapport au pipeline : les colonnes device, vendor,
# event_type, severity, src_ip sont DÉJÀ parsées en base par les parsers.
# On n'a plus besoin de regex lourdes pour les extraire — lecture directe.
# ==============================================================

def build_features(row):
    """
    Construit les 15 features ML depuis une ligne de la table logs.

    Appelée pour chaque log dans predict_batch().
    Les features events_per_minute et delta_since_last sont initialisées
    à 0/300 ici et recalculées avec les vraies valeurs dans predict_batch().

    Args:
        row (dict): Une ligne de la table logs (retournée par RealDictCursor)
                    Clés : id, timestamp, device, device_type, vendor,
                           event, event_type, status, severity, src_ip...

    Returns:
        dict: Dictionnaire avec toutes les features (nommées selon FEATURE_COLS)
    """

    # ── Features temporelles ─────────────────────────────────────────────────
    ts        = row.get("timestamp")
    dt        = ts if isinstance(ts, datetime) else datetime.now()
    hour      = dt.hour                       # 0-23 : heure de l'événement
    dow       = dt.weekday()                  # 0=lundi, 6=dimanche
    biz_hours = 1 if (8 <= hour <= 18 and dow < 5) else 0
    # is_business_hours = 1 si heure normale de travail, 0 sinon
    # Les anomalies arrivent souvent hors heures de bureau (nuit, week-end)

    # ── Vendor ───────────────────────────────────────────────────────────────
    # Normalise "CISCO" → "Cisco" pour correspondre au format appris par le LabelEncoder
    vendor = VENDOR_MAP.get(str(row.get("vendor") or ""), "Cisco")

    # ── Type d'équipement ─────────────────────────────────────────────────────
    # Lit d'abord la colonne device_type (déjà parsée par VendorDetector)
    # Si absent ou invalide → déduit depuis le hostname (même logique que detect_device_type)
    dtr = str(row.get("device_type") or "").lower()
    if dtr in ("router", "routeur"):
        device_type = "router"
    elif dtr in ("switch", "sw"):
        device_type = "switch"
    else:
        # Fallback : analyser le hostname pour deviner le type
        d = str(row.get("device") or "").lower()
        device_type = "router" if any(
            x in d for x in ["routeur","router","r1","r2","r3","edge","wan"]
        ) else "switch"

    hostname = str(row.get("device") or "unknown")

    # ── Sévérité ─────────────────────────────────────────────────────────────
    # La base stocke un entier (3=ERR, 4=WARNING, 5=NOTICE, 6=INFO, 7=DEBUG)
    # Plus le chiffre est bas, plus c'est grave (norme syslog)
    try:
        sev_num = int(row.get("severity") or 6)   # 6=INFO par défaut si absent
    except (ValueError, TypeError):
        sev_num = 6

    # Correction : certains équipements Cisco classifient des événements DOWN
    # en NOTICE (5) ou INFO (6) alors que c'est une vraie erreur.
    # Si le texte contient des mots-clés de DOWN → on force la sévérité à ERR (3)
    # Identique à la correction dans parse_severity() du pipeline d'entraînement
    event_text_raw = str(row.get("event") or "")
    if sev_num in (5, 6) and re.search(
            r"to DOWN|Neighbor Down|peer.*reset|HOLD_TIMER|dead timer",
            event_text_raw, re.IGNORECASE):
        sev_num = 3   # Force à ERR (3) car c'est clairement une erreur réseau

    # ── IP source ─────────────────────────────────────────────────────────────
    # Déjà extraite par les parsers et stockée dans la colonne src_ip en base
    src_ip = str(row.get("src_ip") or "")
    ip_is_internal = (
        1   if src_ip and INTERNAL_NETS.match(src_ip) else   # IP privée → normale
        0   if src_ip and src_ip not in ("", "None") else    # IP publique → suspecte
        0.5                                                    # pas d'IP → neutre
    )

    # ── Statut ────────────────────────────────────────────────────────────────
    # La colonne status contient "up"/"down"/"failed"/"denied"...
    # status_down = 1 si l'événement représente un état négatif, 0 sinon
    status = str(row.get("status") or "").lower()
    status_down = 1 if any(
        x in status for x in ["down", "fail", "denied", "locked", "error"]
    ) else 0

    # ── Extraction depuis le texte brut ───────────────────────────────────────
    # Ces informations ne sont pas dans des colonnes séparées en base
    # → on les extrait du log brut (colonne "event")
    event_text    = str(row.get("event") or "")
    user          = extract_user(event_text)
    user_is_known = (1 if user.lower() in KNOWN_USERS else 0) if user else 0.5
    # user_is_known : 1=connu, 0=inconnu (suspect), 0.5=pas de user dans le log

    # CPU% : cherche des patterns comme "CPU utilization 95%", "current=78%"...
    cpu_val = extract_num(event_text,
                r"current=(\d+)%"
                r"|[Cc][Pp][Uu][^0-9]{0,40}?(\d+)\s*%"       # "CPU ... 95%"
                r"|utilization[^0-9]{0,20}?(\d+)\s*%"          # "utilization 95%"
                r"|cpuhog[^0-9]{0,20}?(\d+)\s*%"               # Cisco CPUHOG
                r"|cputhd[^0-9]{0,20}?(\d+)\s*%"               # Huawei CPUTHD
                r"|load[^0-9]{0,20}?(\d+)\s*%")                # "load 80%"

    # Mémoire% : cherche des patterns comme "Memory 85%", "mem=90%"...
    mem_val = extract_num(event_text,
                r"[Mm]em(?:ory)?[^0-9]{0,40}?(\d+)\s*%"       # "Memory 85%"
                r"|mem=(\d+)%"                                  # "mem=90%"
                r"|memthd[^0-9]{0,20}?(\d+)\s*%"               # Huawei MEMTHD
                r"|[Mm]alloc[^0-9]{0,20}?(\d+)"                # malloc (usage mémoire bas niveau)
                r"|[Rr]am[^0-9]{0,20}?(\d+)\s*%"               # "RAM 75%"
                r"|heap[^0-9]{0,20}?(\d+)\s*%")                # "heap 60%"

    # Température : cherche des patterns comme "42°C", "temperature: 55"...
    temp_val = extract_num(event_text,
                r"(\d+)\s*°?C\b"                               # "42°C" ou "42C"
                r"|[Tt]emp(?:erature)?[^0-9]{0,20}?(\d+)"      # "temperature: 55"
                r"|TEMP[^0-9]{0,20}?(\d+)"                     # Huawei "TEMP 60"
                r"|thermal[^0-9]{0,20}?(\d+)")                 # "thermal 58"

    # Retourne le dictionnaire de features
    # events_per_minute et delta_since_last sont initialisés à des valeurs neutres
    # et seront remplacés par les vraies valeurs calculées dans predict_batch()
    return {
        "vendor"            : vendor,
        "device_type"       : device_type,
        "hostname"          : hostname,
        "severity_num"      : sev_num,
        "hour_of_day"       : hour,
        "day_of_week"       : dow,
        "is_business_hours" : biz_hours,
        "ip_is_internal"    : ip_is_internal,
        "user_is_known"     : user_is_known,
        "cpu_value"         : cpu_val,
        "mem_value"         : mem_val,
        "temp_value"        : temp_val,
        "status_down"       : status_down,
        "events_per_minute" : 0.0,    # sera écrasé dans predict_batch()
        "delta_since_last"  : 300.0,  # 300s = valeur neutre (pas d'historique)
    }


# ==============================================================
# SECTION 6 — PRÉDICTION PAR BATCH
# Cœur du système : lit les logs non analysés, applique le ML, écrit les résultats.
#
# Pipeline par cycle :
#   1. Lire jusqu'à BATCH_SIZE logs (analyzed=False) depuis PostgreSQL
#   2. Construire les features avec build_features()
#   3. Calculer events_per_minute et delta_since_last (features temporelles)
#   4. Encoder vendor/device_type/hostname avec les LabelEncoders du training
#   5. Normaliser les 15 features avec le MinMaxScaler du training
#   6. Appliquer Isolation Forest → score + prédiction (normal ou anomalie)
#   7. Appliquer les règles override RULE_ANOMALIES (force certains events en anomalie)
#   8. Écrire is_anomaly + anomaly_score + analyzed=True en base (UPDATE groupé)
#   9. Afficher un résumé dans le terminal
# ==============================================================

def predict_batch(conn, model, scaler, le_vendor, le_devtype, le_host):
    """
    Analyse un batch de logs non traités et écrit les résultats en base.

    Args:
        conn:      Connexion PostgreSQL active
        model:     Isolation Forest chargé depuis .pkl
        scaler:    MinMaxScaler chargé depuis .pkl
        le_vendor:  LabelEncoder pour la colonne vendor
        le_devtype: LabelEncoder pour device_type
        le_host:    LabelEncoder pour hostname

    Returns:
        int: Nombre de logs traités dans ce cycle (0 = rien à faire)
    """

    # ── Étape 1 : lire les logs non analysés ─────────────────────────────────
    # analyzed IS FALSE OR analyzed IS NULL : couvre les deux cas
    # (nouvelle ligne par défaut NULL, ou explicitement False)
    # ORDER BY timestamp ASC : traitement dans l'ordre chronologique (FIFO)
    with conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
        cur.execute(f"""
            SELECT id, timestamp, device, device_type, vendor,
                   event, event_type, status, severity,
                   src_ip, dst_ip, device_ip
            FROM   logs
            WHERE  analyzed IS FALSE OR analyzed IS NULL
            ORDER  BY timestamp ASC
            LIMIT  {BATCH_SIZE};
        """)
        rows = cur.fetchall()   # Récupère jusqu'à BATCH_SIZE lignes en mémoire

    if not rows:
        return 0   # Rien à analyser → la boucle principale attendra POLL_INTERVAL secondes

    # ── Étape 2 : construire les features de base ─────────────────────────────
    ids      = [r["id"] for r in rows]             # IDs pour les UPDATE finaux
    features = [build_features(r) for r in rows]   # Liste de dicts de features
    df       = pd.DataFrame(features)              # Convertit en DataFrame pandas

    # ── Étape 3 : calculer les features temporelles ───────────────────────────
    # events_per_minute : nombre de logs de cet équipement dans la dernière minute
    # delta_since_last  : secondes écoulées depuis le log précédent du même équipement
    # Ces features capturent les comportements anormaux de fréquence (flooding, silence puis burst)
    epm_list, delta_list = [], []

    for r in rows:
        host = str(r.get("device") or "unknown")
        ts   = r.get("timestamp")
        dt   = ts if isinstance(ts, datetime) else datetime.now()

        # events_per_minute avec une deque glissante sur 60 secondes
        times = _host_times.setdefault(host, _deque())
        # Supprime les timestamps vieux de plus de 60 secondes (fenêtre glissante)
        while times and (dt - times[0]).total_seconds() > 60:
            times.popleft()   # popleft() est O(1) sur deque (vs O(n) sur list)
        epm_list.append(float(len(times)))   # Nombre d'événements dans la fenêtre
        times.append(dt)                     # Ajoute le timestamp courant

        # delta_since_last : 300s si premier log de cet équipement (valeur neutre)
        last  = _host_last.get(host)
        delta = 300.0 if last is None else min((dt - last).total_seconds(), 3600.0)
        # Plafond à 3600s (1h) pour éviter des valeurs extrêmes dans les features
        delta_list.append(delta)
        _host_last[host] = dt   # Mémorise le timestamp courant pour le prochain log

    # Remplace les valeurs neutres initialisées dans build_features()
    df["events_per_minute"] = epm_list
    df["delta_since_last"]  = delta_list

    # ── Étape 4 : encodage avec les LabelEncoders du training ─────────────────
    # RÈGLE CRITIQUE : transform() uniquement, JAMAIS fit() ou fit_transform()
    # Si on refaisait fit() ici, les codes numériques changeraient par rapport
    # au training → le modèle reçoit des codes différents → prédictions fausses
    def safe(le, col):
        """
        Encode une colonne texte avec un LabelEncoder.
        Gère les valeurs inconnues (jamais vues pendant le training)
        en les remplaçant par la première classe connue (fallback sûr).
        Sans ça → le transform() lèverait une ValueError.
        """
        known = set(le.classes_)   # Valeurs connues : {"Cisco", "Juniper", "Huawei", "Aruba"}
        # Remplace les inconnus par la première classe connue (ex: "Aruba")
        df[col] = df[col].apply(lambda x: x if x in known else le.classes_[0])
        return le.transform(df[col])   # Convertit texte → entier (Cisco=0, Huawei=1...)

    df["vendor_enc"]  = safe(le_vendor,  "vendor")       # "Cisco" → 0
    df["devtype_enc"] = safe(le_devtype, "device_type")  # "router" → 0
    df["host_enc"]    = safe(le_host,    "hostname")     # "Router1" → 5

    # ── Étape 5 : normalisation avec le MinMaxScaler du training ──────────────
    # Le scaler ramène chaque feature dans [0, 1] en appliquant :
    #   x_scaled = (x - min_train) / (max_train - min_train)
    # RÈGLE CRITIQUE : transform() uniquement, jamais fit()
    # Le scaler utilise les min/max appris pendant le training.
    # Si on refaisait fit() → les min/max changeraient → distances faussées dans le modèle
    X_scaled = scaler.transform(df[FEATURE_COLS].values)
    # .values → convertit DataFrame en numpy array (format attendu par sklearn)

    # ── Étape 6 : prédiction Isolation Forest ────────────────────────────────
    # Isolation Forest fonctionne par isolation : les points anomaux sont plus
    # faciles à isoler (moins de coupures nécessaires) que les points normaux.
    #
    # decision_function(X) → score de confiance :
    #   score > 0  = normal    (plus c'est positif, plus c'est "normale")
    #   score < 0  = anomalie  (plus c'est négatif, plus c'est suspect)
    #
    # predict(X) → étiquette binaire :
    #    1 = normal
    #   -1 = anomalie (convention sklearn pour les détecteurs d'anomalies)
    scores = model.decision_function(X_scaled)  # array de floats
    y_pred = model.predict(X_scaled)            # array de 1 et -1

    # ── Étape 7 : override par règles APRÈS la prédiction ML ──────────────────
    # Certains event_types sont toujours des anomalies (FAN_FAILURE, VLAN_DELETED...)
    # Le ML peut se tromper sur eux → on force is_anomaly=True par règle.
    # Si la règle se déclenche ET que le ML dit "normal" (score >= 0)
    # → on force aussi le score à -0.30 (anomalie modérée) pour cohérence.
    event_types = [str(r.get("event_type") or "") for r in rows]
    updates = []   # Liste des tuples à écrire en base : (is_anomaly, score, analyzed, id)

    for i in range(len(ids)):
        rule_hit = event_types[i] in RULE_ANOMALIES      # La règle se déclenche-t-elle ?
        is_anom  = rule_hit or (y_pred[i] == -1)         # Anomalie si ML OU règle
        # Si la règle force une anomalie mais le ML avait un score positif → on corrige
        score = -0.30 if (rule_hit and scores[i] >= 0) else float(scores[i])
        updates.append((bool(is_anom), score, True, ids[i]))
        # Tuple : (is_anomaly, anomaly_score, analyzed=True, id)

    # ── Étape 8 : écriture en base (UPDATE groupé) ────────────────────────────
    # execute_batch() envoie tous les UPDATE en une seule opération réseau
    # beaucoup plus rapide que 500 UPDATE séparés (réduit les aller-retours réseau)
    with conn.cursor() as cur:
        psycopg2.extras.execute_batch(cur, """
            UPDATE logs
            SET    is_anomaly    = %s,
                   anomaly_score = %s,
                   analyzed      = %s
            WHERE  id = %s;
        """, updates)
        conn.commit()   # Valide tous les UPDATE en une seule transaction

    # ── Étape 9 : affichage terminal ──────────────────────────────────────────
    # Affiche uniquement les anomalies avec leur source (ML ou règle)
    # pour ne pas noyer les logs normaux dans le terminal
    n_anom = sum(1 for u in updates if u[0])   # Compte les is_anomaly=True
    now    = datetime.now().strftime("%H:%M:%S")

    if n_anom > 0:
        print(f"\n  [{now}] {len(rows)} logs — {n_anom} ANOMALIE(S) !")
        for i, row in enumerate(rows):
            if updates[i][0]:   # Seulement les anomalies
                # [REGLE] = forcé par RULE_ANOMALIES (règle métier)
                # [ML]    = détecté par Isolation Forest uniquement
                source = "[REGLE]" if event_types[i] in RULE_ANOMALIES else "[ML]   "
                print(
                    f"    {source} "
                    f"ID={row['id']:>5} "
                    f"[{str(row.get('device','?')):12s}] "
                    f"{str(row.get('event_type','?')):22s} "
                    f"score={updates[i][1]:.3f}"
                )
                # Affiche les 75 premiers caractères du log brut pour contexte
                print(f"           {str(row.get('event',''))[:75]}")
    else:
        print(f"  [{now}] {len(rows)} logs analyses — tous NORMAUX")

    return len(rows)   # Nombre de logs traités dans ce cycle


# ==============================================================
# SECTION 7 — MAIN
# Lance le script :
#   1. Charge les 5 fichiers .pkl du training (model, scaler, 3 encodeurs)
#   2. Se connecte à PostgreSQL
#   3. Boucle infinie : predict_batch → attente → predict_batch
#   4. Reconnexion automatique si la connexion PostgreSQL est perdue
#   5. Résumé propre à l'arrêt (Ctrl+C)
# ==============================================================

def main():
    S = "=" * 62
    print(f"\n{S}")
    print("  Prediction — table logs (network_monitoring)")
    print(S)

    # ── Chargement des 5 fichiers .pkl ────────────────────────────────────────
    # Ces fichiers contiennent TOUT ce qu'a appris l'entraînement :
    #   - le modèle Isolation Forest (les arbres d'isolation)
    #   - le scaler (min et max de chaque feature du jeu d'entraînement)
    #   - les 3 encodeurs (mapping texte → entier pour vendor, device_type, hostname)
    # Si un seul fichier manque → on ne peut pas prédire → arrêt immédiat
    print("\n  Chargement du modele et transformateurs...")
    try:
        model      = joblib.load(MODEL_PKL)    # Isolation Forest entraîné
        scaler     = joblib.load(SCALER_PKL)   # MinMaxScaler (min/max du training)
        le_vendor  = joblib.load(LE_VENDOR)    # LabelEncoder : vendor
        le_devtype = joblib.load(LE_DEVTYPE)   # LabelEncoder : device_type
        le_host    = joblib.load(LE_HOST)      # LabelEncoder : hostname
        print("  OK — modele charge.")
    except FileNotFoundError as e:
        print(f"\n  ERREUR : {e}")
        print("\n  Lance pipeline_isolation_forest.py d'abord pour generer les .pkl")
        return   # Arrêt propre : sans les .pkl on ne peut rien faire

    # ── Connexion PostgreSQL ───────────────────────────────────────────────────
    # Connexion directe (pas de pool) car ce script est mono-thread.
    # La reconnexion automatique est gérée dans la boucle ci-dessous.
    print("\n  Connexion PostgreSQL...")
    try:
        conn = psycopg2.connect(**DB_CONFIG)
        print("  Connecte a network_monitoring.")
    except Exception as e:
        print(f"  ERREUR connexion : {e}")
        return

    # Compte les logs en attente avant de démarrer (pour information)
    with conn.cursor() as cur:
        cur.execute("""
            SELECT COUNT(*) FROM logs
            WHERE analyzed IS FALSE OR analyzed IS NULL;
        """)
        pending = cur.fetchone()[0]

    print(f"\n  Logs en attente : {pending}")
    print(f"  Polling toutes les {POLL_INTERVAL}s | Batch : {BATCH_SIZE}")
    print(f"  Ctrl+C pour arreter\n  {S}")

    # ── Boucle infinie ────────────────────────────────────────────────────────
    # Tourne indéfiniment jusqu'à Ctrl+C.
    # Deux vitesses :
    #   - Logs disponibles → 1 seconde entre les batches (rattrapage rapide)
    #   - Aucun log → POLL_INTERVAL secondes d'attente (économie CPU)
    total = 0   # Compteur total de logs traités depuis le démarrage
    try:
        while True:
            try:
                n = predict_batch(conn, model, scaler,
                                  le_vendor, le_devtype, le_host)
                total += n

                if n == 0:
                    # Aucun log à traiter → on attend avant de relancer
                    print(f"  [{datetime.now().strftime('%H:%M:%S')}]"
                          f" Attente {POLL_INTERVAL}s... (total : {total})")
                    time.sleep(POLL_INTERVAL)
                else:
                    # Des logs ont été traités → on relance rapidement
                    # (il peut y avoir d'autres logs en attente dans la même table)
                    time.sleep(1)

            except psycopg2.OperationalError:
                # Connexion perdue (timeout, redémarrage PostgreSQL, réseau...) →
                # tentative de reconnexion automatique sans arrêter le script
                print("  Connexion perdue — reconnexion...")
                try:
                    conn = psycopg2.connect(**DB_CONFIG)
                except Exception:
                    time.sleep(10)   # Attend 10s avant de réessayer la reconnexion

    except KeyboardInterrupt:
        # ── Arrêt propre sur Ctrl+C ───────────────────────────────────────────
        # Affiche un résumé final avant de fermer la connexion
        with conn.cursor() as cur:
            cur.execute(
                "SELECT COUNT(*) FROM logs WHERE is_anomaly = TRUE;")
            total_anom = cur.fetchone()[0]   # Total d'anomalies dans toute la base

        print(f"\n\n  Arret. Session : {total} logs traites")
        print(f"  Anomalies totales en base : {total_anom}")
        conn.close()   # Ferme proprement la connexion PostgreSQL
        print(f"\n{S}\n")


# Lance main() uniquement si ce script est exécuté directement.
# Ne s'exécute PAS si ce fichier est importé par un autre module.
if __name__ == "__main__":
    main()
