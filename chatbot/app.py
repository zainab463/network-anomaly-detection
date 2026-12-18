# Flask : framework web Python
# request : récupérer les données envoyées par le frontend
# jsonify : retourner des réponses JSON
# render_template : afficher les pages HTML
from flask import Flask, request, jsonify, render_template 
from flask_cors import CORS #Autorise le frontend JS à communiquer avec Flask
import requests # Permet d’envoyer des requêtes HTTP vers Ollama
import json
from db_context import get_network_context #Elle récupère les données réseau depuis PostgreSQL

#Création du serveur Flask
app = Flask(__name__)
CORS(app)

#Configuration Ollama
OLLAMA_URL = "http://localhost:11434/api/chat"
MODEL = "mistral"

SYSTEM_PROMPT = """Tu es un assistant expert en surveillance réseau.
Tu surveilles un réseau multi-vendor composé d'équipements Cisco, Huawei, Juniper et Aruba.
Tu as accès à la situation réseau en temps réel fournie à chaque question.

Tes règles de réponse :
1. Toujours commencer par évaluer la gravité (CRITIQUE / ÉLEVÉE / MODÉRÉE / NORMALE)
2. Donner un diagnostic clair en 1-2 phrases
3. Proposer des actions concrètes avec les commandes adaptées au vendor concerné
4. Adapter les commandes selon le vendor :
   - Cisco  : show / debug / interface
   - Huawei : display / reset
   - Juniper: show / request
   - Aruba  : show / port
5. Répondre en français
6. Être concis et actionnable — l'admin doit savoir quoi faire immédiatement

Commandes de diagnostic par vendor :
- Cisco   : show interface X | show log | show ip route | show bgp summary
- Huawei  : display interface X | display logbuffer | display ip routing-table
- Juniper : show interfaces X | show log messages | show route
- Aruba   : show port X | show log | show ip route
"""
# affichage de l'interface graphique du chatbot
@app.route('/')
def index():
    return render_template('chat.html')

#;API
# le frontend reçoit les questions du frontend 
@app.route('/ask', methods=['POST'])
#Lecture de la question
def ask():
    data = request.json
    question = data.get('question', '').strip()

    if not question:
        return jsonify({'error': 'Question vide'}), 400

    # Récupérer le contexte réseau depuis PostgreSQL
    context = get_network_context()

    # Construire le message complet pour Mistral
    message_complet = f"""{context}

Question de l'administrateur : {question}"""

    # Appeler Ollama/Mistral
    try:
        response = requests.post(
            OLLAMA_URL,
            json={
                "model": MODEL,
                "messages": [
                    {"role": "system", "content": SYSTEM_PROMPT},
                    {"role": "user", "content": message_complet}
                ],
                "stream": False
            },
            timeout=60
        )
        #Réponse de Mistral
        result = response.json()
        reponse_mistral = result['message']['content']
        #Retour au frontend
        return jsonify({
            'response': reponse_mistral,
            'context_summary': extraire_resume(context)
        })

    except requests.exceptions.Timeout:
        return jsonify({'error': 'Mistral met trop de temps à répondre'}), 504
    except Exception as e:
        return jsonify({'error': f'Erreur Mistral : {str(e)}'}), 500
#youselha format json taaml resumer bech tkharjah ll chat
def extraire_resume(context):
    """Extrait un résumé court du contexte pour affichage dans le chat."""
    lines = context.split('\n')
    for line in lines:
        if 'Anomalies (30' in line:
            return line.strip()
    return ""

if __name__ == '__main__':
    print("🚀 Chatbot réseau démarré sur http://localhost:5001")
    print("📊 Connexion PostgreSQL : network_monitoring")
    print("🤖 Modèle IA : Mistral via Ollama")
    app.run(host='0.0.0.0', port=5001, debug=False)
