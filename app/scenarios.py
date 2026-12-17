"""Les 5 scenarios de compromission et le calcul des scores de risque."""
from collections import Counter

from fastapi import HTTPException

from app import queries

SEUIL_CRITIQUE = 4      # criticite >= 4 : machine consideree critique
POIDS_DEPENDANCE = 3    # points par service dependant (score logique)

SCENARIOS = {
    1: {
        "titre": "Serveur web de la DMZ compromis",
        "machine": "WEB-01",
        "description": "Un attaquant exploite le serveur web expose a Internet.",
    },
    2: {
        "titre": "Active Directory compromis",
        "machine": "AD-02",
        "description": "Exploitation de Zerologon sur le controleur de domaine AD-02.",
    },
    3: {
        "titre": "Base de donnees de production compromise",
        "machine": "DB-PROD-01",
        "description": "L'attaquant obtient un acces direct a la base de donnees de production.",
    },
    4: {
        "titre": "Serveur de sauvegarde compromis",
        "machine": "BACKUP-01",
        "description": "Le serveur de sauvegarde est compromis (risque de destruction ou vol des backups).",
    },
    5: {
        "titre": "Poste administrateur compromis",
        "machine": "ADMIN-PC-02",
        "description": "Le poste d'un administrateur est compromis par hameconnage ou malware (aucun acces reseau entrant).",
    },
}


def lister_scenarios() -> list[dict]:
    return [
        {"numero": n, "titre": s["titre"], "machine": s["machine"]}
        for n, s in SCENARIOS.items()
    ]


def _calculer_scores(source: dict, atteignables: list[dict], dependants: list[str]) -> dict:
    """score_reseau  = criticite de la machine compromise + somme des criticites
                       des machines atteignables
       score_logique = POIDS_DEPENDANCE x nombre de services dependants
       score_risque  = score_reseau + score_logique"""
    reseau = (source["criticite"] or 0) + sum(m["criticite"] or 0 for m in atteignables)
    logique = POIDS_DEPENDANCE * len(dependants)
    return {
        "score_reseau": reseau,
        "score_logique": logique,
        "score_risque": reseau + logique,
    }


def analyser_scenario(numero: int, depth: int = 3) -> dict:
    if numero not in SCENARIOS:
        raise HTTPException(status_code=404, detail="Scenario introuvable (1 a 5)")

    sc = SCENARIOS[numero]
    hostname = sc["machine"]
    source = queries.trouver_machine(hostname)

    atteignables = queries.machines_atteignables(hostname, depth)
    amont = queries.machines_qui_atteignent(hostname, depth)
    vulns = queries.vulnerabilites(hostname)
    chemins = queries.chemins_vers_critiques(hostname, depth + 3)
    touches = queries.services_touches(hostname, depth)
    dependants = queries.services_dependants(hostname, depth)

    return {
        "numero": numero,
        "titre": sc["titre"],
        "description": sc["description"],
        "machine_compromise": hostname,
        "exposee_directement": source["exposee"],
        "profondeur": depth,
        **_calculer_scores(source, atteignables, dependants),
        "machines_atteignables": len(atteignables),
        "machines_amont": len(amont),
        "machines_critiques": [
            m for m in atteignables if (m["criticite"] or 0) >= SEUIL_CRITIQUE
        ],
        "par_zone": dict(Counter(m["zone"] or "inconnue" for m in atteignables)),
        "vulnerabilites": vulns,
        "chemins_vers_ressources_critiques": chemins,
        "services_touches": touches,
        "services_dependants": dependants,
        "machines": atteignables,
    }


def comparer_scenarios(depth: int = 3) -> list[dict]:
    """Resume des 5 scenarios, du plus dangereux au moins dangereux."""
    resume = []
    for numero in SCENARIOS:
        r = analyser_scenario(numero, depth)
        resume.append(
            {
                "numero": numero,
                "titre": r["titre"],
                "machine": r["machine_compromise"],
                "exposee": r["exposee_directement"],
                "vecteur": [v["cve"] for v in r["vulnerabilites"]],
                "machines_atteignables": r["machines_atteignables"],
                "machines_critiques": len(r["machines_critiques"]),
                "services_dependants": len(r["services_dependants"]),
                "score_reseau": r["score_reseau"],
                "score_logique": r["score_logique"],
                "score_risque": r["score_risque"],
            }
        )
    return sorted(resume, key=lambda x: x["score_risque"], reverse=True)
