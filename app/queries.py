"""Requetes Cypher du projet (aucune logique HTTP ici)."""
from fastapi import HTTPException

from app.database import run_query


def _borne(valeur: int, minimum: int = 1, maximum: int = 10) -> int:
    """Les longueurs de chemin ne peuvent pas etre des parametres Cypher :
    on les injecte dans la requete, donc on force un entier borne."""
    return max(minimum, min(int(valeur), maximum))


def lister_machines() -> list[dict]:
    return run_query(
        """
        MATCH (m:Machine)
        RETURN m.hostname AS hostname, m.zone AS zone, m.criticite AS criticite
        ORDER BY m.hostname
        """
    )


def trouver_machine(hostname: str) -> dict:
    """Renvoie la machine ou leve une 404."""
    rows = run_query(
        """
        MATCH (m:Machine {hostname: $hostname})
        RETURN m.hostname AS hostname, m.zone AS zone,
               m.criticite AS criticite, coalesce(m.exposee, false) AS exposee
        """,
        {"hostname": hostname},
    )
    if not rows:
        raise HTTPException(status_code=404, detail=f"Machine introuvable : {hostname}")
    return rows[0]


def machines_qui_atteignent(hostname: str, depth: int) -> list[dict]:
    """Impact amont : machines qui peuvent atteindre la cible."""
    d = _borne(depth)
    return run_query(
        f"""
        MATCH (m:Machine)-[:CONNECTE_A*1..{d}]->(c:Machine {{hostname: $hostname}})
        WHERE m <> c
        RETURN DISTINCT m.hostname AS hostname, m.zone AS zone, m.criticite AS criticite
        ORDER BY m.zone, m.hostname
        """,
        {"hostname": hostname},
    )


def machines_atteignables(hostname: str, depth: int) -> list[dict]:
    """Blast radius : machines atteignables depuis la source."""
    d = _borne(depth)
    return run_query(
        f"""
        MATCH (s:Machine {{hostname: $hostname}})-[:CONNECTE_A*1..{d}]->(x:Machine)
        WHERE x <> s
        RETURN DISTINCT x.hostname AS hostname, x.zone AS zone, x.criticite AS criticite
        ORDER BY x.criticite DESC, x.hostname
        """,
        {"hostname": hostname},
    )


def chemins_attaque(hostname: str, max_depth: int, limit: int) -> list[dict]:
    """Chemins depuis les machines exposees vers la cible.
    Les machines intermediaires ne doivent pas etre exposees (sinon
    l'attaquant pourrait commencer directement par elles)."""
    d = _borne(max_depth)
    return run_query(
        f"""
        MATCH (a:Machine {{exposee: true}}), (b:Machine {{hostname: $hostname}})
        WHERE a <> b
        MATCH p = (a)-[:CONNECTE_A*1..{d}]->(b)
        WHERE ALL(n IN nodes(p) WHERE SINGLE(x IN nodes(p) WHERE x = n))
          AND ALL(n IN nodes(p)[1..-1] WHERE coalesce(n.exposee, false) = false)
        RETURN [n IN nodes(p) | n.hostname] AS chemin, length(p) AS sauts
        ORDER BY sauts
        LIMIT $limit
        """,
        {"hostname": hostname, "limit": int(limit)},
    )


def vulnerabilites(hostname: str) -> list[dict]:
    return run_query(
        """
        MATCH (:Machine {hostname: $hostname})-[:A_VULN]->(v:Vulnerabilite)
        RETURN v.cve AS cve, v.nom AS nom, v.cvss AS cvss
        ORDER BY v.cvss DESC
        """,
        {"hostname": hostname},
    )


def chemins_vers_critiques(hostname: str, depth: int, criticite: int = 5) -> list[dict]:
    """Plus court chemin vers chaque machine de criticite maximale."""
    d = _borne(depth)
    return run_query(
        f"""
        MATCH (s:Machine {{hostname: $hostname}}), (c:Machine {{criticite: $criticite}})
        WHERE s <> c
        MATCH p = shortestPath((s)-[:CONNECTE_A*1..{d}]->(c))
        RETURN c.hostname AS cible,
               [n IN nodes(p) | n.hostname] AS chemin,
               length(p) AS sauts
        ORDER BY sauts, cible
        """,
        {"hostname": hostname, "criticite": criticite},
    )


def services_touches(hostname: str, depth: int) -> list[str]:
    """Services heberges sur la machine compromise ou sur celles qu'elle atteint."""
    d = _borne(depth, minimum=0)
    rows = run_query(
        f"""
        MATCH (s:Machine {{hostname: $hostname}})-[:CONNECTE_A*0..{d}]->(x:Machine)-[:HEBERGE]->(sv:Service)
        RETURN DISTINCT sv.nom AS service
        ORDER BY service
        """,
        {"hostname": hostname},
    )
    return [r["service"] for r in rows]


def services_dependants(hostname: str, depth: int) -> list[str]:
    """Dependances logiques : services (non deja touches par le reseau) qui
    dependent d'un service touche, directement ou indirectement (DEPEND_DE)."""
    d = _borne(depth, minimum=0)
    rows = run_query(
        f"""
        MATCH (s:Machine {{hostname: $hostname}})-[:CONNECTE_A*0..{d}]->(:Machine)-[:HEBERGE]->(t:Service)
        WITH collect(DISTINCT t) AS touches
        UNWIND touches AS t
        MATCH (dep:Service)-[:DEPEND_DE*1..5]->(t)
        WHERE NOT dep IN touches
        RETURN DISTINCT dep.nom AS service
        ORDER BY service
        """,
        {"hostname": hostname},
    )
    return [r["service"] for r in rows]
