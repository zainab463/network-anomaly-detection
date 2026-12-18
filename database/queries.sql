-- ============================================
-- Requêtes de test et vérification
-- Base : network_monitoring
-- ============================================

-- Vérifier les tables ;vérifie que tout fonctionne
\dt

-- Compter les enregistrements
SELECT 'raw_logs' AS table_name, COUNT(*) AS count FROM raw_logs
UNION ALL
SELECT 'logs', COUNT(*) FROM logs;

-- Afficher les derniers logs
SELECT * FROM logs ORDER BY id DESC LIMIT 10;

-- Statistiques par type d'événement
SELECT event_type, COUNT(*) as total
FROM logs
GROUP BY event_type
ORDER BY total DESC;

-- Statistiques par niveau de sévérité
SELECT severity, COUNT(*) as total
FROM logs
GROUP BY severity
ORDER BY severity;

-- Logs non analysés
SELECT COUNT(*) as unanalyzed FROM logs WHERE analyzed = FALSE;

-- Anomalies détectées
SELECT COUNT(*) as anomalies FROM logs WHERE is_anomaly = TRUE;

-- Jointure raw_logs + logs
SELECT 
    r.id as raw_id,
    r.raw_message,
    l.device,
    l.event_type,
    l.severity
FROM raw_logs r
LEFT JOIN logs l ON r.id = l.raw_log_id
ORDER BY r.id DESC
LIMIT 10;