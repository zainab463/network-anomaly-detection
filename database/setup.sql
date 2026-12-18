-- ============================================
-- Script de création de la base de données ;crée l'utilisateur + la base
-- Projet : Détection d'anomalies réseau
-- ============================================

-- Supprimer si existe
DROP DATABASE IF EXISTS network_monitoring;
DROP USER IF EXISTS network_admin;

-- Créer l'utilisateur
CREATE USER network_admin WITH PASSWORD 'your_db_password';

-- Créer la base de données
CREATE DATABASE network_monitoring 
    OWNER postgres
    ENCODING 'UTF8';

-- Confirmation
SELECT 'Base de données network_monitoring créée avec succès !' AS status;