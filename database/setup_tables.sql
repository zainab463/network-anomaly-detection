-- ============================================================================
-- SETUP DES TABLES POUR LE SYSTÈME MULTI-VENDOR ;crée raw_logs + logs + index + permissions
-- Structure simplifiée : timestamp + message pour raw_logs
-- ============================================================================



-- ============================================================================
-- TABLE: raw_logs
-- Stocke les logs bruts tels qu'ils arrivent
-- ============================================================================

CREATE TABLE raw_logs (
    id SERIAL PRIMARY KEY,
    timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    raw_message TEXT NOT NULL,
    processed BOOLEAN DEFAULT FALSE
);

-- Index pour améliorer les performances
CREATE INDEX idx_raw_logs_processed ON raw_logs(processed);
CREATE INDEX idx_raw_logs_timestamp ON raw_logs(timestamp);

-- Commentaires
COMMENT ON TABLE raw_logs IS 'Logs bruts non traités';
COMMENT ON COLUMN raw_logs.id IS 'Identifiant unique auto-incrémenté';
COMMENT ON COLUMN raw_logs.timestamp IS 'Date et heure de réception du log';
COMMENT ON COLUMN raw_logs.raw_message IS 'Message de log brut complet';
COMMENT ON COLUMN raw_logs.processed IS 'Indique si le log a été traité';

-- ============================================================================
-- TABLE: logs
-- Stocke les logs parsés et normalisés multi-vendor
-- ============================================================================

CREATE TABLE logs (
    -- Identifiants
    id SERIAL PRIMARY KEY,
    raw_log_id INTEGER REFERENCES raw_logs(id) ON DELETE CASCADE,
    
    -- Temps et équipement
    timestamp TIMESTAMP NOT NULL,
    device VARCHAR(50) NOT NULL,
    device_type VARCHAR(20),
    vendor VARCHAR(20),
    device_ip VARCHAR(45),
    
    -- Événement
    event TEXT NOT NULL,
    event_type VARCHAR(100),
    
    -- Détails techniques
    interface VARCHAR(50),
    status VARCHAR(20),
    protocol VARCHAR(20),
    severity INTEGER,
    
    -- Adresses réseau
    src_ip VARCHAR(45),
    dst_ip VARCHAR(45),
    
    -- Machine Learning
    analyzed BOOLEAN DEFAULT FALSE,
    is_anomaly BOOLEAN DEFAULT FALSE,
    anomaly_score FLOAT,
    
    -- Métadonnées
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

-- Index pour améliorer les performances
CREATE INDEX idx_logs_timestamp ON logs(timestamp);
CREATE INDEX idx_logs_device ON logs(device);
CREATE INDEX idx_logs_vendor ON logs(vendor);
CREATE INDEX idx_logs_event_type ON logs(event_type);
CREATE INDEX idx_logs_device_vendor ON logs(device, vendor);
CREATE INDEX idx_logs_analyzed ON logs(analyzed);
CREATE INDEX idx_logs_is_anomaly ON logs(is_anomaly);

-- Commentaires
COMMENT ON TABLE logs IS 'Logs parsés et normalisés de tous les vendors';
COMMENT ON COLUMN logs.raw_log_id IS 'Référence au log brut original';
COMMENT ON COLUMN logs.timestamp IS 'Timestamp extrait du log';
COMMENT ON COLUMN logs.device IS 'Nom de l''équipement (hostname)';
COMMENT ON COLUMN logs.device_type IS 'Type d''équipement (router, switch, firewall)';
COMMENT ON COLUMN logs.vendor IS 'Fabricant (CISCO, JUNIPER, HUAWEI, ARUBA)';
COMMENT ON COLUMN logs.device_ip IS 'Adresse IP de l''équipement';
COMMENT ON COLUMN logs.event IS 'Message d''événement complet';
COMMENT ON COLUMN logs.event_type IS 'Type d''événement normalisé (INTERFACE_UP, LOGIN_SUCCESS, etc.)';
COMMENT ON COLUMN logs.interface IS 'Interface réseau concernée';
COMMENT ON COLUMN logs.status IS 'Statut (up, down, success, failed, etc.)';
COMMENT ON COLUMN logs.protocol IS 'Protocole (SSH, TELNET, OSPF, BGP, etc.)';
COMMENT ON COLUMN logs.severity IS 'Niveau de sévérité (0-7)';
COMMENT ON COLUMN logs.src_ip IS 'IP source (pour ACL, login, etc.)';
COMMENT ON COLUMN logs.dst_ip IS 'IP destination (pour ACL, neighbor, etc.)';
COMMENT ON COLUMN logs.analyzed IS 'Indique si le log a été analysé par ML';
COMMENT ON COLUMN logs.is_anomaly IS 'Indique si le log est une anomalie détectée';


-- ============================================================================
-- PERMISSIONS
-- ============================================================================

GRANT ALL PRIVILEGES ON TABLE raw_logs TO network_admin;
GRANT ALL PRIVILEGES ON TABLE logs TO network_admin;
GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO network_admin;

-- grafana_reader : lecture seule pour Grafana
DO $$ BEGIN
    IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'grafana_reader') THEN
        CREATE ROLE grafana_reader WITH LOGIN PASSWORD 'change_me';
    END IF;
END $$;
GRANT SELECT ON TABLE logs TO grafana_reader;
GRANT SELECT ON TABLE raw_logs TO grafana_reader;
-- ============================================================================
-- VÉRIFICATION
-- ============================================================================

-- Afficher la structure des tables
SELECT 
    table_name,
    column_name,
    data_type,
    is_nullable
FROM information_schema.columns
WHERE table_name IN ('raw_logs', 'logs')
ORDER BY table_name, ordinal_position;

-- ============================================================================
-- DONNÉES DE TEST (optionnel)
-- ============================================================================

-- Insérer quelques logs de test
INSERT INTO raw_logs (raw_message) VALUES 
('Jan 15 10:30:45 Router1 %LINEPROTO-5-UPDOWN: Line protocol on Interface GigabitEthernet0/1, changed state to up'),
('Jan 15 10:31:00 Switch1 %SEC_LOGIN-5-LOGIN_SUCCESS: Login Success [user: admin] from 192.168.1.50'),
('2024-01-15T10:32:00 router1 mib2d[1234]: SNMP_TRAP_LINK_UP: ifIndex 512');

-- Vérifier l'insertion
SELECT id, timestamp, LEFT(raw_message, 80) as message_preview, processed
FROM raw_logs;

-- ============================================================================
-- FIN DU SCRIPT
-- ============================================================================

SELECT 'Tables créées avec succès !' as status;