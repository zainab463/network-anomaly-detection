import psycopg2

print("Test de connexion PostgreSQL...")

try:
    conn = psycopg2.connect(
        host='localhost',
        port=5432,
        database='network_monitoring',
        user='network_admin',
        password='your_db_password'
    )
    print("… Connexion rÃ©ussie !")
    conn.close()
except Exception as e:
    print(f"âŒ Erreur: {e}")
