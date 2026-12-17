# Cyber Risk Map - P15

Cartographie des risques cyber sur un graphe Neo4j : impact, blast radius,
chemins d'attaque et 5 scenarios de compromission.

## Structure

```
CyberRiskMap/
├── .env                  # identifiants Neo4j (non versionne)
├── .env.example          # modele du .env
├── requirements.txt
├── app/                  # API FastAPI
│   ├── config.py         # lecture du .env
│   ├── database.py       # connexion Neo4j + run_query
│   ├── queries.py        # requetes Cypher
│   ├── scenarios.py      # 5 scenarios + scores de risque
│   └── main.py           # routes HTTP
├── frontend/
│   └── interface.py      # interface Streamlit
└── scripts/
    └── fix_data.py       # corrections de donnees (a lancer une fois)
```

## Installation (PowerShell)

```powershell
py -m venv venv
.\venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

Cree le fichier `.env` a partir de `.env.example` avec ton mot de passe Neo4j.

## Lancement

Toujours depuis la racine `CyberRiskMap`, Neo4j demarre :

```powershell
# Terminal 1 : API  ->  http://127.0.0.1:8000/docs
uvicorn app.main:app --reload

# Terminal 2 : interface  ->  http://localhost:8501
streamlit run frontend/interface.py
```

Donnees (une seule fois) : lance `infrastructure.cypher` dans Neo4j Browser,
puis `python -m scripts.fix_data`.

## Scores de risque

- `score_reseau` = criticite de la machine compromise + somme des criticites des machines atteignables
- `score_logique` = 3 x nombre de services dependants (relation DEPEND_DE)
- `score_risque` = score_reseau + score_logique

Les constantes sont dans `app/scenarios.py`.
