"""API FastAPI - Cyber Risk Map (P15).

Lancer depuis la racine du projet :
    uvicorn app.main:app --reload
"""
from collections import Counter
from contextlib import asynccontextmanager

from fastapi import FastAPI, Query, Request
from fastapi.responses import JSONResponse
from neo4j.exceptions import AuthError, Neo4jError, ServiceUnavailable

from app import queries, scenarios
from app.database import close_driver, run_query


@asynccontextmanager
async def lifespan(_: FastAPI):
    yield
    close_driver()


app = FastAPI(title="Cyber Risk Map - P15", lifespan=lifespan)


# ---------------------------------------------------------------
# Gestion des erreurs Neo4j (messages clairs au lieu d'un 500 brut)
# ---------------------------------------------------------------
@app.exception_handler(ServiceUnavailable)
async def neo4j_indisponible(_: Request, __: ServiceUnavailable):
    return JSONResponse(
        status_code=503,
        content={"detail": "Neo4j est injoignable : verifie qu'il est demarre (bolt 7687)."},
    )


@app.exception_handler(AuthError)
async def neo4j_auth(_: Request, __: AuthError):
    return JSONResponse(
        status_code=503,
        content={"detail": "Authentification Neo4j refusee : verifie le fichier .env."},
    )


@app.exception_handler(Neo4jError)
async def neo4j_erreur(_: Request, exc: Neo4jError):
    return JSONResponse(status_code=500, content={"detail": f"Erreur Neo4j : {exc.message}"})


# ---------------------------------------------------------------
# Routes de base
# ---------------------------------------------------------------
@app.get("/")
def home():
    return {"status": "online", "message": "Marhba f API dyal P15"}


@app.get("/health")
def health():
    """Verifie la connexion a Neo4j."""
    run_query("RETURN 1 AS ok")
    return {"neo4j": "ok"}


@app.get("/machines")
def get_machines():
    return queries.lister_machines()


# ---------------------------------------------------------------
# Analyses
# ---------------------------------------------------------------
@app.get("/impact/{hostname}")
def impact(hostname: str, depth: int = Query(4, ge=1, le=8)):
    """Impact amont : chkoun y9der ywsel l la cible."""
    queries.trouver_machine(hostname)
    machines = queries.machines_qui_atteignent(hostname, depth)
    return {
        "cible": hostname,
        "profondeur": depth,
        "total": len(machines),
        "par_zone": dict(Counter(m["zone"] or "inconnue" for m in machines)),
        "machines": machines,
    }


@app.get("/blast-radius/{hostname}")
def blast_radius(hostname: str, depth: int = Query(3, ge=1, le=8)):
    """Blast radius : achno y9der l-attaquant ywsel lih mn source."""
    queries.trouver_machine(hostname)
    atteignables = queries.machines_atteignables(hostname, depth)
    return {
        "source": hostname,
        "profondeur": depth,
        "total": len(atteignables),
        "par_zone": dict(Counter(m["zone"] or "inconnue" for m in atteignables)),
        "critiques": [
            m for m in atteignables if (m["criticite"] or 0) >= scenarios.SEUIL_CRITIQUE
        ],
        "machines": atteignables,
    }


@app.get("/path/{hostname}")
def attack_paths(
    hostname: str,
    max_depth: int = Query(5, ge=1, le=8),
    limit: int = Query(25, ge=1, le=100),
):
    """Chemins d'attaque : machines exposees -> cible."""
    queries.trouver_machine(hostname)
    chemins = queries.chemins_attaque(hostname, max_depth, limit)
    return {
        "cible": hostname,
        "total": len(chemins),
        "plus_court": chemins[0] if chemins else None,
        "chemins": chemins,
    }


# ---------------------------------------------------------------
# Scenarios de compromission
# ---------------------------------------------------------------
@app.get("/scenarios")
def liste_scenarios():
    return scenarios.lister_scenarios()


@app.get("/scenario/{numero}")
def scenario(numero: int, depth: int = Query(3, ge=1, le=5)):
    return scenarios.analyser_scenario(numero, depth)


@app.get("/comparaison")
def comparaison(depth: int = Query(3, ge=1, le=5)):
    return scenarios.comparer_scenarios(depth)
